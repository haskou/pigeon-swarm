// SPDX-License-Identifier: AGPL-3.0-only
//! Proof that no Pigeon signing domain collides with a message that libsignal
//! signs, nor with a protobuf message (ADR 0011 §2.3, blocker B7 of ADR 0006).
//!
//! Two signing contexts collide when a message valid in one can be read as a
//! message valid in the other, under the same key. With prefixed messages that
//! happens exactly when the two prefixes are prefix-related (one starts with
//! the other, or they are equal). So every registered signing domain is
//! checked against the fixed prefix of every libsignal signed message at the
//! pinned commit, and against protobuf: no byte string that starts with `pig`
//! decodes as protobuf, so a Pigeon record signed as `domain || fields` is
//! never a protobuf message, whatever the fields are.
//!
//! This file holds no string literal that starts with `pigeon.`: the workspace
//! scan of the parent module reads it, and its controls must not register
//! anything.

use super::registry::all_signing_domains;

/// One message prefix that libsignal signs, at libsignal `b2a5c30` (v0.105.4,
/// ADR 0001 §2.8). The prefix is the concatenation of `parts`.
struct LibsignalSigningContext {
    /// Where libsignal builds the message, for the failure report.
    name: &'static str,
    parts: &'static [&'static [u8]],
}

impl LibsignalSigningContext {
    fn prefix(&self) -> Vec<u8> {
        self.parts.concat()
    }
}

/// `ALTERNATE_IDENTITY_SIGNATURE_PREFIX_1`, `rust/protocol/src/identity_key.rs`.
const ALTERNATE_IDENTITY_PREFIX_1: &[u8] = &[0xFF; 32];
/// `ALTERNATE_IDENTITY_SIGNATURE_PREFIX_2`, `rust/protocol/src/identity_key.rs`.
const ALTERNATE_IDENTITY_PREFIX_2: &[u8] = b"Signal_PNI_Signature";

/// Every message libsignal signs at the pinned commit, by its fixed prefix
/// (every `calculate_signature` call in the libsignal crates of `Cargo.lock`;
/// only `rust/core` and `rust/protocol` sign anything; ADR 0011 §2.3 lists
/// them with the key that signs each). Pigeon's own prekey signer is
/// `generate_prekeys` in `crates/crypto/src/prekeys.rs`. The first five are
/// signed with the identity key. The last one is signed with a sender key, not
/// the identity key; it is listed so the claim covers every libsignal signing
/// context. Sealed sender certificates are signed by server keys over protobuf
/// bytes; the protobuf test below covers them.
const LIBSIGNAL_SIGNING_CONTEXTS: &[LibsignalSigningContext] = &[
    LibsignalSigningContext {
        name: "signed prekey: serialized `KeyType::Djb` public key (rust/core/src/curve.rs)",
        parts: &[&[0x05]],
    },
    LibsignalSigningContext {
        name: "Kyber prekey, round 3 (always built, refused by Pigeon): `KeyType::Kyber1024` (rust/protocol/src/kem.rs)",
        parts: &[&[0x08]],
    },
    LibsignalSigningContext {
        name: "Kyber prekey, cargo feature `kyber768` (off): `KeyType::Kyber768`",
        parts: &[&[0x07]],
    },
    LibsignalSigningContext {
        name: "Kyber prekey, cargo feature `mlkem1024` (Pigeon's prekeys): serialized `KeyType::MLKEM1024` public key",
        parts: &[&[0x0A]],
    },
    LibsignalSigningContext {
        name: "alternate identity signature (`IdentityKeyPair::sign_alternate_identity`)",
        parts: &[ALTERNATE_IDENTITY_PREFIX_1, ALTERNATE_IDENTITY_PREFIX_2],
    },
    LibsignalSigningContext {
        name: "`SenderKeyMessage` version byte 0x33 (rust/protocol/src/protocol.rs; sender key)",
        parts: &[&[0x33]],
    },
];

/// Whether one of `first` and `second` starts with the other.
fn prefix_related(first: &[u8], second: &[u8]) -> bool {
    first.starts_with(second) || second.starts_with(first)
}

/// `(domain, context name)` for every domain in `domains` that is prefix-related
/// to a libsignal signing context.
fn libsignal_collisions(domains: &[&[u8]]) -> Vec<(String, &'static str)> {
    let mut collisions = Vec::new();
    for domain in domains {
        for context in LIBSIGNAL_SIGNING_CONTEXTS {
            if prefix_related(domain, &context.prefix()) {
                collisions.push((domain.escape_ascii().to_string(), context.name));
            }
        }
    }
    collisions
}

/// Whether `bytes` decodes as a protobuf message (any message type: the field
/// key is read before any field is matched, so `()` stands for every type).
fn decodes_as_protobuf(bytes: &[u8]) -> bool {
    <() as prost::Message>::decode(bytes).is_ok()
}

/// What a signed record looks like after its domain: arbitrary field bytes.
/// The proof must hold whatever follows the domain.
const SAMPLE_FIELDS: &[&[u8]] = &[
    b"",
    &[0x00],
    &[0x01, 0x02, 0x03],
    &[0x0A, 0x00],
    &[0xFF; 64],
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity_records::wire::{DeviceList, IdentityDoc, Profile};
    use crate::mailbox_v1::wire::GetRequest;

    #[test]
    fn no_signing_domain_is_prefix_related_to_a_libsignal_signing_context() {
        let collisions = libsignal_collisions(&all_signing_domains());
        assert!(
            collisions.is_empty(),
            "signing domains that collide with libsignal: {collisions:?}"
        );
    }

    #[test]
    fn no_signed_record_decodes_as_protobuf_whatever_its_fields() {
        for domain in all_signing_domains() {
            for fields in SAMPLE_FIELDS {
                let message = [domain, fields].concat();
                assert!(
                    !decodes_as_protobuf(&message),
                    "`{}` followed by {fields:?} decodes as protobuf",
                    domain.escape_ascii()
                );
            }
        }
    }

    #[test]
    fn no_signed_record_decodes_as_a_generated_pigeon_message() {
        for domain in all_signing_domains() {
            assert!(
                <GetRequest as prost::Message>::decode(domain).is_err(),
                "`{}`",
                domain.escape_ascii()
            );
            // the identity records travel as protobuf too.
            assert!(<IdentityDoc as prost::Message>::decode(domain).is_err());
            assert!(<DeviceList as prost::Message>::decode(domain).is_err());
            assert!(<Profile as prost::Message>::decode(domain).is_err());
        }
    }

    // Planted-bug controls.

    #[test]
    fn the_first_byte_p_alone_is_a_valid_protobuf_tag() {
        // B7 of ADR 0006: 0x70 is field 14, wire type 0 (varint). `pi` is
        // that field with the value 0x69 and decodes; the next byte, `g`
        // (0x67), has wire type 7, which no protobuf decoder accepts.
        assert!(decodes_as_protobuf(b"pi"));
        assert!(decodes_as_protobuf(&[0x70, 0x01]));
        assert!(!decodes_as_protobuf(b"pig"));
        assert!(!decodes_as_protobuf(&[0x67]));
    }

    #[test]
    fn a_domain_that_starts_with_a_libsignal_prefix_is_reported() {
        for (bad, context) in [
            (&[0x05, b'x'][..], "KeyType::Djb"),
            (&[0x08][..], "KeyType::Kyber1024"),
            (&[0x07, 0x00][..], "KeyType::Kyber768"),
            (&[0x0A][..], "KeyType::MLKEM1024"),
            (&[0x33, b'p'][..], "SenderKeyMessage"),
        ] {
            let collisions = libsignal_collisions(&[bad]);
            assert_eq!(collisions.len(), 1, "{bad:?}");
            assert!(collisions[0].1.contains(context), "{collisions:?}");
        }
    }

    #[test]
    fn a_domain_that_is_a_prefix_of_the_alternate_identity_context_is_reported() {
        let short: &[u8] = &[0xFF, 0xFF];
        let long = [
            ALTERNATE_IDENTITY_PREFIX_1,
            ALTERNATE_IDENTITY_PREFIX_2,
            b"x",
        ]
        .concat();
        for domain in [short, long.as_slice()] {
            let collisions = libsignal_collisions(&[domain]);
            assert_eq!(collisions.len(), 1, "{domain:?}");
            assert!(collisions[0].1.contains("alternate identity"));
        }
    }

    #[test]
    fn a_domain_that_shares_only_later_bytes_is_not_reported() {
        let unrelated: &[u8] = &[b'p', 0x05, 0x08, 0xFF, 0x33];
        assert_eq!(libsignal_collisions(&[unrelated]), []);
        assert_eq!(libsignal_collisions(&[]), []);
    }

    #[test]
    fn the_alternate_identity_prefix_is_the_libsignal_one() {
        let prefix = LIBSIGNAL_SIGNING_CONTEXTS
            .iter()
            .find(|context| context.name.contains("alternate identity"))
            .map(LibsignalSigningContext::prefix);
        let mut expected = vec![0xFF; 32];
        expected.extend_from_slice(b"Signal_PNI_Signature");
        assert_eq!(prefix, Some(expected));
    }
}
