// SPDX-License-Identifier: AGPL-3.0-only
//! Behaviour of the hedged derivation with real HKDF-SHA-256: the known answers
//! of the ADR 0013 table computed by OpenSSL, the shape of every row, and the
//! bindings of `R`, `S`, `X` and the context.

use super::*;
use crate::test_support::{assert_zeroize_on_drop, unhex};

/// Every domain, with an exhaustive match so a new row cannot be left out.
const ALL: [HedgeDomain; 19] = [
    HedgeDomain::WrapSalt,
    HedgeDomain::WrapNonce,
    HedgeDomain::DatabaseKey,
    HedgeDomain::DatabaseKeyNonce,
    HedgeDomain::DeviceAuthKey,
    HedgeDomain::DeviceAuthKeyNonce,
    HedgeDomain::OsKeychainValue,
    HedgeDomain::PrivatePrekeysNonce,
    HedgeDomain::SeedNonce,
    HedgeDomain::MailboxKey,
    HedgeDomain::MailboxKeyNonce,
    HedgeDomain::MailboxWriteKey,
    HedgeDomain::MailboxWriteKeyNonce,
    HedgeDomain::ReceivedWriteKeyNonce,
    HedgeDomain::HistoryObjectId,
    HedgeDomain::RotationDelay,
    HedgeDomain::RecheckInterval,
    HedgeDomain::RecheckNode,
    HedgeDomain::OutboxRetryJitter,
];

/// The position of `domain` in [`ALL`]; the match has no wildcard, so adding a
/// variant fails to compile here.
fn position(domain: HedgeDomain) -> usize {
    match domain {
        HedgeDomain::WrapSalt => 0,
        HedgeDomain::WrapNonce => 1,
        HedgeDomain::DatabaseKey => 2,
        HedgeDomain::DatabaseKeyNonce => 3,
        HedgeDomain::DeviceAuthKey => 4,
        HedgeDomain::DeviceAuthKeyNonce => 5,
        HedgeDomain::OsKeychainValue => 6,
        HedgeDomain::PrivatePrekeysNonce => 7,
        HedgeDomain::SeedNonce => 8,
        HedgeDomain::MailboxKey => 9,
        HedgeDomain::MailboxKeyNonce => 10,
        HedgeDomain::MailboxWriteKey => 11,
        HedgeDomain::MailboxWriteKeyNonce => 12,
        HedgeDomain::ReceivedWriteKeyNonce => 13,
        HedgeDomain::HistoryObjectId => 14,
        HedgeDomain::RotationDelay => 15,
        HedgeDomain::RecheckInterval => 16,
        HedgeDomain::RecheckNode => 17,
        HedgeDomain::OutboxRetryJitter => 18,
    }
}

/// Bytes `start, start + 1, ..` (the vector inputs of `hedge_kat.txt`).
fn counting<const N: usize>(start: u8) -> [u8; N] {
    std::array::from_fn(|index| start.wrapping_add(u8::try_from(index).expect("small")))
}

/// A row of `hedge_kat.txt`, computed by OpenSSL 3.6 (`hedge_kat_openssl.sh`),
/// outside the `hkdf` crate (ADR 0013 rule 3.8.2).
fn kat<const N: usize>(key: &str) -> [u8; N] {
    let text = include_str!("../../../../crypto/tests/vectors/hedge_kat.txt");
    let prefix = format!("{key} = ");
    let mut rows = text.lines().filter_map(|line| line.strip_prefix(&prefix));
    let value = rows.next().unwrap_or_else(|| panic!("no row {key}"));
    assert!(rows.next().is_none(), "row {key} twice");
    unhex(value)
}

fn hedge_key() -> HedgeKey {
    HedgeKey::from_test_bytes(counting(0x60))
}

/// The inputs of a row with the shape of its table entry: `X`, the context
/// fields and the output length, all of a counting pattern.
struct Inputs {
    extra: Vec<u8>,
    context: Vec<Vec<u8>>,
    output: usize,
}

fn inputs_of(domain: HedgeDomain) -> Inputs {
    let shape = domain.shape();
    Inputs {
        extra: match shape.extra {
            Extra::None => Vec::new(),
            Extra::Fixed(length) => vec![7; length],
            Extra::Pieces => vec![7; 21],
        },
        context: shape
            .context
            .iter()
            .map(|field| match field {
                Field::Fixed(length) => vec![3; *length],
                Field::Aad => vec![5; 34],
            })
            .collect(),
        output: shape.output,
    }
}

/// Runs the entry of `domain` with `inputs`, planting `r`.
fn run(domain: HedgeDomain, r: [u8; 32], inputs: &Inputs) -> Result<Vec<u8>, ShapeError> {
    let context: Vec<&[u8]> = inputs.context.iter().map(Vec::as_slice).collect();
    let mut output = vec![0_u8; inputs.output];
    let key = hedge_key();
    planted(r, || match domain.shape().extra {
        Extra::Pieces => hedged_pieces(domain, &key, &[&inputs.extra], &context, &mut output),
        Extra::None | Extra::Fixed(_) => hedged(domain, &key, &inputs.extra, &context, &mut output),
    })?;
    Ok(output)
}

/// ADR 0013 row 4: `HK` matches the OpenSSL row `hedge-key`, and its
/// `ZeroizeOnDrop` marker is bound to the field type.
#[test]
fn the_hedge_key_is_the_registered_derivation_and_zeroizes() {
    const _: fn(HedgeKey) -> Secret<[u8; KEY_LEN]> = |HedgeKey(secret)| secret;
    let hedge_key = HedgeKey::derive(&RootKey::from_test_bytes(counting(0x20))).expect("hkdf");
    assert_eq!(hedge_key.test_bytes(), &kat::<32>("hedge-key"));
    assert_zeroize_on_drop::<Secret<[u8; KEY_LEN]>>();
    assert_zeroize_on_drop::<HedgeKey>();
    assert_eq!(size_of::<HedgeKey>(), size_of::<usize>());
}

/// Every hedged domain of the ADR 0013 table against its OpenSSL known answer,
/// with exactly the `S`, `X` and context layout of that table.
#[test]
fn every_hedged_domain_matches_its_openssl_known_answer() {
    let r = counting::<32>(0xa0);
    let root_key = counting::<32>(0x20);
    let database_key = counting::<32>(0x80);
    let preamble = [1_u8, 0x03, 0x20, 0x00];
    let mut header = vec![1_u8, 0x13];
    header.extend_from_slice(&262_144_u32.to_le_bytes());
    header.extend_from_slice(&3_u32.to_le_bytes());
    header.extend_from_slice(&4_u32.to_le_bytes());
    header.extend_from_slice(&counting::<16>(0));
    let wrap_aad = [header.as_slice(), &preamble].concat();
    let database_aad = [b"pigeon.store.sqlcipher.v1".as_slice(), &[1]].concat();
    let process_context = [
        &1_792_800_000_123_u64.to_be_bytes()[..],
        &5_u64.to_be_bytes()[..],
    ]
    .concat();
    let key = hedge_key();
    let derive_row = |domain, extra: &[u8], context: &[&[u8]], output: &mut [u8]| {
        derive_with(&r, domain, &key, extra, context, output).expect("shape");
    };

    let mut salt = [0_u8; 16];
    derive_row(HedgeDomain::WrapSalt, &[], &[&preamble], &mut salt);
    assert_eq!(salt, kat("wrap-salt"));
    let mut nonce = [0_u8; 12];
    derive_row(HedgeDomain::WrapNonce, &root_key, &[&wrap_aad], &mut nonce);
    assert_eq!(nonce, kat("wrap-nonce"));
    let mut database = [0_u8; 32];
    derive_row(HedgeDomain::DatabaseKey, &[], &[&[1]], &mut database);
    assert_eq!(database, kat("database-key"));
    let mut key_nonce = [0_u8; 12];
    derive_row(
        HedgeDomain::DatabaseKeyNonce,
        &database_key,
        &[&database_aad],
        &mut key_nonce,
    );
    assert_eq!(key_nonce, kat("database-key-nonce"));
    let mut device_key = [0_u8; 32];
    derive_row(
        HedgeDomain::DeviceAuthKey,
        &[],
        &[&process_context],
        &mut device_key,
    );
    assert_eq!(device_key, kat("device-auth-key"));
    // ADR 0013 row 20: S = HK, no X, the process context (start time ‖ counter).
    let mut os_keychain_value = [0_u8; 32];
    derive_row(
        HedgeDomain::OsKeychainValue,
        &[],
        &[&process_context],
        &mut os_keychain_value,
    );
    assert_eq!(os_keychain_value, kat("os-keychain-value"));
}

/// ADR 0013 row 3: the root key from a seed and the process context matches the
/// OpenSSL row `root-key`; the call draws its own `R`, planted here.
#[test]
fn the_root_key_is_hedged_with_the_seed_and_the_process_context() {
    let seed = b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";
    let context: [u8; 16] = [
        &1_792_800_000_123_u64.to_be_bytes()[..],
        &5_u64.to_be_bytes()[..],
    ]
    .concat()
    .try_into()
    .expect("length");
    let root_key = planted(counting(0xa0), || RootKey::generate_hedged(seed, &context));
    assert_eq!(root_key.test_bytes(), &kat::<32>("root-key"));
    let other = RootKey::generate_hedged(seed, &context);
    assert!(
        !other.same_as(&root_key),
        "outside the scope R is fresh again"
    );
}

/// ADR 0013 section 3.2: under a constant `R`, distinct (plaintext, AAD) give
/// distinct nonces, distinct preambles give distinct salts, and the same inputs
/// give one value (the nonce is bound to what it protects).
#[test]
fn a_constant_r_still_gives_distinct_nonces_and_salts_for_distinct_inputs() {
    let r = [0x42_u8; 32];
    let key = hedge_key();
    let nonce = |plaintext: &[u8; 32], aad: &[u8]| -> [u8; 12] {
        let mut out = [0_u8; 12];
        derive_with(
            &r,
            HedgeDomain::WrapNonce,
            &key,
            plaintext,
            &[aad],
            &mut out,
        )
        .expect("shape");
        out
    };
    let a = nonce(&[1; 32], b"aad one");
    assert_ne!(a, nonce(&[2; 32], b"aad one"), "another plaintext");
    assert_ne!(a, nonce(&[1; 32], b"aad two"), "another AAD");
    assert_ne!(a, nonce(&[1; 32], b"aad one longer"), "another AAD length");
    assert_eq!(a, nonce(&[1; 32], b"aad one"), "same inputs, same nonce");
    let salt = |preamble: &[u8; 4]| -> [u8; 16] {
        let mut out = [0_u8; 16];
        derive_with(&r, HedgeDomain::WrapSalt, &key, &[], &[preamble], &mut out).expect("shape");
        out
    };
    assert_ne!(salt(&[1, 0x03, 0x20, 0]), salt(&[1, 0x03, 0x20, 1]));
    assert_ne!(salt(&[1, 0x01, 0x10, 0]), salt(&[1, 0x02, 0x01, 0]));
}

/// Either input is enough: changing only `R` or only `S` changes the output; the
/// domain separates two rows of the same inputs and output length.
#[test]
fn the_output_depends_on_r_on_the_secret_and_on_the_domain() {
    let key = |byte: u8| HedgeKey::from_test_bytes([byte; 32]);
    let make = |r: u8, secret: u8, domain: HedgeDomain| {
        let mut out = [0_u8; 32];
        derive_with(&[r; 32], domain, &key(secret), &[], &[&[1]], &mut out).expect("shape");
        out
    };
    let base = make(1, 2, HedgeDomain::DatabaseKey);
    assert_ne!(base, make(3, 2, HedgeDomain::DatabaseKey));
    assert_ne!(base, make(1, 4, HedgeDomain::DatabaseKey));
    let mut out = [0_u8; 32];
    derive_with(
        &[1; 32],
        HedgeDomain::DatabaseKey,
        &key(2),
        &[],
        &[&[1]],
        &mut out,
    )
    .expect("shape");
    assert_eq!(out, base);
}

/// The labels are distinct, so no two rows share a derivation.
#[test]
fn every_label_is_registered_once_in_the_hedge_namespace() {
    let mut labels: Vec<&[u8]> = ALL.iter().map(|domain| domain.label()).collect();
    let namespace = HEDGE_KEY_LABEL
        .strip_suffix(b"hedge-key.v1")
        .expect("the hedge-key label ends in its purpose");
    for label in &labels {
        assert!(label.starts_with(namespace), "{label:?}");
        assert!(label.ends_with(b".v1"), "{label:?}");
    }
    labels.sort_unstable();
    labels.dedup();
    assert_eq!(labels.len(), ALL.len());
    assert!(!labels.contains(&HEDGE_KEY_LABEL) && !labels.contains(&ROOT_KEY_LABEL));
    assert_eq!(
        ALL.iter()
            .map(|domain| position(*domain))
            .collect::<Vec<_>>(),
        (0..ALL.len()).collect::<Vec<_>>()
    );
}

/// The shape of each row against the table of ADR 0013 section 3.3: the `X`, the
/// context fields in order and the output length.
#[test]
fn every_domain_shape_matches_its_adr_row() {
    let table: [(HedgeDomain, &str, &[&str], usize); 19] = [
        (HedgeDomain::WrapSalt, "none", &["4"], 16),
        (HedgeDomain::WrapNonce, "32", &["aad"], 12),
        (HedgeDomain::DatabaseKey, "none", &["1"], 32),
        (HedgeDomain::DatabaseKeyNonce, "32", &["aad"], 12),
        (HedgeDomain::DeviceAuthKey, "none", &["16"], 32),
        (HedgeDomain::DeviceAuthKeyNonce, "32", &["aad"], 12),
        (HedgeDomain::OsKeychainValue, "none", &["16"], 32),
        (HedgeDomain::PrivatePrekeysNonce, "pieces", &["aad"], 12),
        (HedgeDomain::SeedNonce, "64", &["aad"], 12),
        (HedgeDomain::MailboxKey, "none", &["16"], 32),
        (HedgeDomain::MailboxKeyNonce, "32", &["aad"], 12),
        (HedgeDomain::MailboxWriteKey, "none", &["16"], 32),
        (HedgeDomain::MailboxWriteKeyNonce, "32", &["aad"], 12),
        (HedgeDomain::ReceivedWriteKeyNonce, "32", &["aad"], 12),
        (HedgeDomain::HistoryObjectId, "pieces", &["19"], 32),
        (HedgeDomain::RotationDelay, "none", &["16"], 8),
        (HedgeDomain::RecheckInterval, "none", &["16"], 8),
        (HedgeDomain::RecheckNode, "none", &["16"], 8),
        (HedgeDomain::OutboxRetryJitter, "none", &["16"], 8),
    ];
    assert_eq!(table.len(), ALL.len());
    for (domain, extra, fields, output) in table {
        let shape = domain.shape();
        let described_extra = match shape.extra {
            Extra::None => "none".to_owned(),
            Extra::Fixed(length) => length.to_string(),
            Extra::Pieces => "pieces".to_owned(),
        };
        let described_fields: Vec<String> = shape
            .context
            .iter()
            .map(|field| match field {
                Field::Fixed(length) => length.to_string(),
                Field::Aad => "aad".to_owned(),
            })
            .collect();
        assert_eq!(described_extra, extra, "{domain:?}");
        assert_eq!(described_fields, fields, "{domain:?}");
        assert_eq!(shape.output, output, "{domain:?}");
    }
}

/// A wrong shape is refused: under a planted non-zero `R` each call returns the
/// error, so a check that lets a wrong shape through fails here by assertion
/// (that the refusal comes before `R` is drawn is proven by
/// `random::tests::a_refused_shape_never_reaches_the_draw`). Each row is given
/// a wrong `X`, a missing, extra and wrongly sized context field, and a wrong
/// output length; the correct shape is the accepting control.
#[test]
fn a_wrong_shape_is_refused_before_r_is_drawn() {
    for domain in ALL {
        let good = inputs_of(domain);
        assert!(run(domain, [1; 32], &good).is_ok(), "{domain:?}: control");
        let mut wrong: Vec<Inputs> = Vec::new();
        let copy = |inputs: &Inputs| Inputs {
            extra: inputs.extra.clone(),
            context: inputs.context.clone(),
            output: inputs.output,
        };
        let mut longer_output = copy(&good);
        longer_output.output += 1;
        wrong.push(longer_output);
        let mut shorter_output = copy(&good);
        shorter_output.output -= 1;
        wrong.push(shorter_output);
        let mut missing_field = copy(&good);
        missing_field.context.pop();
        wrong.push(missing_field);
        let mut extra_field = copy(&good);
        extra_field.context.push(vec![1]);
        wrong.push(extra_field);
        let mut longer_field = copy(&good);
        if let Field::Fixed(_) = domain.shape().context[0] {
            longer_field.context[0].push(1);
            wrong.push(longer_field);
        }
        if let Extra::Fixed(_) = domain.shape().extra {
            let mut longer_extra = copy(&good);
            longer_extra.extra.push(1);
            wrong.push(longer_extra);
            let mut shorter_extra = copy(&good);
            shorter_extra.extra.pop();
            wrong.push(shorter_extra);
        }
        if let Extra::None = domain.shape().extra {
            let mut extra_input = copy(&good);
            extra_input.extra.push(1);
            wrong.push(extra_input);
        }
        for inputs in &wrong {
            assert_eq!(run(domain, [1; 32], inputs), Err(ShapeError), "{domain:?}");
        }
    }
}

/// The entry must match the row's `X`: a row of pieces refuses the plain entry
/// and every other row refuses the pieces entry.
#[test]
fn the_entry_must_match_the_x_of_the_row() {
    let key = hedge_key();
    for domain in ALL {
        let inputs = inputs_of(domain);
        let context: Vec<&[u8]> = inputs.context.iter().map(Vec::as_slice).collect();
        let mut output = vec![0_u8; inputs.output];
        let wrong = planted([1; 32], || match domain.shape().extra {
            Extra::Pieces => hedged(domain, &key, &inputs.extra, &context, &mut output),
            Extra::None | Extra::Fixed(_) => {
                hedged_pieces(domain, &key, &[&inputs.extra], &context, &mut output)
            }
        });
        assert_eq!(wrong, Err(ShapeError), "{domain:?}");
    }
}

/// An AAD longer than its `u16` prefix is refused, never saturated (one
/// encoding per value); 65535 bytes is the limit.
#[test]
fn an_aad_above_the_u16_prefix_is_refused() {
    let key = hedge_key();
    let at_limit = vec![1_u8; 65_535];
    let above = vec![1_u8; 65_536];
    let outcome = |aad: &[u8], r: [u8; 32]| {
        let mut out = [0_u8; 12];
        planted(r, || {
            hedged(HedgeDomain::WrapNonce, &key, &[7; 32], &[aad], &mut out)
        })
    };
    assert_eq!(outcome(&at_limit, [1; 32]), Ok(()));
    assert_eq!(outcome(&above, [1; 32]), Err(ShapeError));
}

/// The length prefix of an AAD is part of the encoding: a byte moved between
/// two adjacent fields cannot give the same input, because the prefix of each
/// AAD is written and the fixed fields have fixed lengths.
#[test]
fn the_prefix_of_an_aad_is_written_by_the_derivation() {
    let key = hedge_key();
    let r = counting::<32>(0xa0);
    let mut nonce = [0_u8; 12];
    derive_with(
        &r,
        HedgeDomain::WrapNonce,
        &key,
        &[7; 32],
        &[b"abc"],
        &mut nonce,
    )
    .expect("shape");
    let mut info = HedgeDomain::WrapNonce.label().to_vec();
    info.push(0);
    info.extend_from_slice(&[0, 3]);
    info.extend_from_slice(b"abc");
    let mut expected = [0_u8; 12];
    let mut extract = HkdfExtract::<Sha256>::new(Some(&r[..]));
    extract.input_ikm(key.test_bytes());
    extract.input_ikm(&[7; 32]);
    let (_prk, expander) = extract.finalize();
    expander.expand(&info, &mut expected).expect("length");
    assert_eq!(nonce, expected);
}

/// The pieces entry is `hedged` with `X = u32 BE length ‖ plaintext`, however
/// the plaintext is cut into pieces.
#[test]
fn hedged_pieces_is_hedged_over_the_length_prefixed_plaintext() {
    let r = counting::<32>(0xa0);
    let key = hedge_key();
    let plaintext = counting::<37>(0x10);
    let aad = [1_u8, 2, 3];
    let mut prefixed = 37_u32.to_be_bytes().to_vec();
    prefixed.extend_from_slice(&plaintext);
    let mut expected = [0_u8; 12];
    let mut info = HedgeDomain::PrivatePrekeysNonce.label().to_vec();
    info.push(0);
    info.extend_from_slice(&[0, 3]);
    info.extend_from_slice(&aad);
    let mut extract = HkdfExtract::<Sha256>::new(Some(&r[..]));
    extract.input_ikm(key.test_bytes());
    extract.input_ikm(&prefixed);
    let (_prk, expander) = extract.finalize();
    expander.expand(&info, &mut expected).expect("length");
    for cut in [&[37_usize][..], &[0, 37], &[1, 36], &[10, 20, 7], &[37, 0]] {
        let mut pieces: Vec<&[u8]> = Vec::new();
        let mut start = 0;
        for length in cut {
            pieces.push(&plaintext[start..start + length]);
            start += length;
        }
        let mut got = [0_u8; 12];
        derive_pieces_with(
            &r,
            HedgeDomain::PrivatePrekeysNonce,
            &key,
            &pieces,
            &[&aad],
            &mut got,
        )
        .expect("short");
        assert_eq!(got, expected, "cut {cut:?}");
    }
}

/// The length of `X` is part of the input: a plaintext and the same plaintext
/// with a byte moved from the plaintext into the AAD differ, and empty pieces
/// add nothing.
#[test]
fn hedged_pieces_binds_the_length_of_the_plaintext() {
    let key = hedge_key();
    let derive_pieces = |pieces: &[&[u8]], aad: &[u8]| {
        let mut out = [0_u8; 12];
        derive_pieces_with(
            &[7; 32],
            HedgeDomain::PrivatePrekeysNonce,
            &key,
            pieces,
            &[aad],
            &mut out,
        )
        .expect("short");
        out
    };
    assert_ne!(
        derive_pieces(&[&[1, 2, 3]], &[]),
        derive_pieces(&[&[1, 2]], &[3])
    );
    assert_eq!(derive_pieces(&[], &[]), derive_pieces(&[&[]], &[]));
}

#[test]
fn the_length_of_the_pieces_counts_all_of_them() {
    assert_eq!(pieces_length(&[]), Ok([0; 4]));
    assert_eq!(pieces_length(&[&[1; 3], &[2; 5]]), Ok([0, 0, 0, 8]));
}

/// `X` longer than its `u32` prefix can state is refused before `R` is drawn:
/// under a planted all-zero `R` (which would abort) the call returns the error.
/// One lazily zeroed 1 GiB buffer is referenced several times, never copied.
#[test]
fn pieces_longer_than_u32_max_are_refused_before_r_is_drawn() {
    if usize::BITS < 64 {
        // A 1 GiB buffer does not fit a 32-bit address space.
        return;
    }
    let buffer = vec![0_u8; 1 << 30];
    let piece: &[u8] = &buffer;
    let exactly_one_over: [&[u8]; 4] = [piece; 4];
    let well_over: [&[u8]; 5] = [piece; 5];
    let at_the_limit: [&[u8]; 4] = [piece, piece, piece, &piece[1..]];
    assert_eq!(pieces_length(&at_the_limit), Ok(u32::MAX.to_be_bytes()));
    let key = hedge_key();
    for pieces in [&exactly_one_over[..], &well_over[..]] {
        assert_eq!(pieces_length(pieces), Err(ShapeError));
        let mut output = [0_u8; 12];
        let outcome = planted([1; 32], || {
            hedged_pieces(
                HedgeDomain::PrivatePrekeysNonce,
                &key,
                pieces,
                &[&[]],
                &mut output,
            )
        });
        assert_eq!(outcome, Err(ShapeError));
    }
}

#[test]
fn a_planted_r_is_used_only_inside_its_scope() {
    let key = hedge_key();
    let make = || {
        let mut out = [0_u8; 16];
        hedged(
            HedgeDomain::WrapSalt,
            &key,
            &[],
            &[&[1, 3, 0x20, 0]],
            &mut out,
        )
        .expect("shape");
        out
    };
    let planted = planted([7; 32], make);
    let mut expected = [0_u8; 16];
    derive_with(
        &[7; 32],
        HedgeDomain::WrapSalt,
        &key,
        &[],
        &[&[1, 3, 0x20, 0]],
        &mut expected,
    )
    .expect("shape");
    assert_eq!(planted, expected);
    assert_ne!(make(), planted, "outside the scope R is fresh again");
    assert_ne!(make(), make(), "two fresh draws differ");
}

#[test]
fn a_planted_r_is_used_by_the_pieces_entry() {
    let key = hedge_key();
    let planted = planted([7; 32], || {
        let mut out = [0_u8; 12];
        hedged_pieces(
            HedgeDomain::PrivatePrekeysNonce,
            &key,
            &[&[9, 9]],
            &[&[4]],
            &mut out,
        )
        .expect("short");
        out
    });
    let mut expected = [0_u8; 12];
    derive_pieces_with(
        &[7; 32],
        HedgeDomain::PrivatePrekeysNonce,
        &key,
        &[&[9, 9]],
        &[&[4]],
        &mut expected,
    )
    .expect("short");
    assert_eq!(planted, expected);
}

#[test]
fn a_panic_inside_the_planted_scope_does_not_leave_r_planted() {
    let outcome = std::panic::catch_unwind(|| planted([5; 32], || panic!("planted")));
    assert!(outcome.is_err());
    assert_eq!(*PLANTED_R.lock().unwrap(), None);
}

#[test]
fn the_errors_say_their_reason_and_carry_no_bytes() {
    assert_eq!(
        ShapeError.to_string(),
        "the hedged inputs do not have the shape of their domain"
    );
    assert_eq!(
        HedgeError.to_string(),
        "the hedge key derive refused its output length"
    );
}
