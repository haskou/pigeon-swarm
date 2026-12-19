// SPDX-License-Identifier: AGPL-3.0-only
//! The node identities that process tests start from: sealed identities under
//! the test operator key `[0x5a; 32]` (the public instance), each with the proof
//! of work of its key. The operator key and every identity here are public test
//! data, never for a real node.
//!
//! A node grinds a real proof at the floor (28 bits, 2^28 hashes, 19 s on
//! average) for a key that has none, so a data directory that holds a proof
//! starts at once. `A` and `B` also have the least floor nonce of their key
//! below 2^22 with at least 29 zero bits, so a real grind for them takes under
//! a second and a stored floor proof is also a 29-bit proof; with them come a
//! proof below the floor and a proof of exactly 28 bits. The four others
//! (`EXTRA`) only have their floor proof: they give a test that starts more than
//! two nodes one `PeerId` per node.
//!
//! The proofs of `A` and `B` were found by a search outside this crate (Python 3
//! `hashlib` over `SHA-256("pigeon.node-peerid-pow.v1" || 0x00 || 0x01 || key ||
//! nonce)`, nonce big endian), and every proof is checked against the product by
//! `fixture_data.rs`. To make new ones: seal a node secret and an identity seed
//! under the test operator key, then grind the key (until it has such a least
//! nonce, for a fast identity). The process tests of other crates include this
//! file with `#[path]`; it has no dependency but `std`.

/// The sealed file and the floor proof of `A`, which the unit tests of the node
/// also start from, so the crate holds one copy of them.
#[path = "../../../src/identity/fixture_a.rs"]
mod fixture_a;

/// A sealed identity and the proof of work of its key.
pub struct IdentityData {
    /// `node-secret.public.v1`, in hex.
    pub node_secret_hex: &'static str,
    /// `identity.public.v1`, in hex.
    pub identity_hex: &'static str,
    /// The `PeerId` of the identity key.
    pub peer_id: &'static str,
    /// A proof of at least 28 zero bits, in hex: the least floor nonce for a
    /// fast identity.
    pub floor_proof_hex: &'static str,
}

/// An identity whose floor grind is short, with two more proofs of its key.
pub struct FastIdentity {
    /// The sealed files and the floor proof.
    pub keys: IdentityData,
    /// A proof with 20 to 27 zero bits, in hex.
    pub below_floor_proof_hex: &'static str,
    /// A proof with exactly 28 zero bits, in hex.
    pub exact_28_proof_hex: &'static str,
}

impl IdentityData {
    /// The bytes of `node-secret.public.v1`.
    pub fn node_secret(&self) -> Vec<u8> {
        decode_hex(self.node_secret_hex)
    }

    /// The bytes of `identity.public.v1`.
    pub fn identity(&self) -> Vec<u8> {
        decode_hex(self.identity_hex)
    }

    /// The 9 bytes of the floor proof.
    pub fn floor_proof(&self) -> [u8; 9] {
        proof_of(self.floor_proof_hex)
    }
}

impl FastIdentity {
    /// The 9 bytes of the proof below the floor.
    pub fn below_floor_proof(&self) -> [u8; 9] {
        proof_of(self.below_floor_proof_hex)
    }

    /// The 9 bytes of the proof of exactly 28 bits.
    pub fn exact_28_proof(&self) -> [u8; 9] {
        proof_of(self.exact_28_proof_hex)
    }
}

fn proof_of(text: &str) -> [u8; 9] {
    decode_hex(text).try_into().unwrap()
}

fn decode_hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// Identity A: least floor nonce 514380, below-floor nonce 862996, exact-28 nonce 888485182.
pub static A: FastIdentity = FastIdentity {
    keys: IdentityData {
        node_secret_hex: "0102005dac95ff7c31e24d5d9632ae4d6c9edf80d2ee7cbbbc56ff4f8a49c906e35b23813caa9f244f2cb602ac5c76071521f120a258fdeb8f8f6136b5ecbd",
        identity_hex: fixture_a::IDENTITY_HEX,
        peer_id: "12D3KooWHXkzue6XfR4drNrjfUG3MJzZSNjeMFt98ixafUJQ4z5P",
        floor_proof_hex: fixture_a::FLOOR_PROOF_HEX,
    },
    below_floor_proof_hex: "0100000000000d2b14",
    exact_28_proof_hex: "010000000034f5353e",
};

/// Identity B: least floor nonce 2912785, below-floor nonce 441697, exact-28 nonce 166700524.
pub static B: FastIdentity = FastIdentity {
    keys: IdentityData {
        node_secret_hex: "0102007230058052da884a792ceebe837f594ebc6f96913c7eb0f6cfe622e240f07eb4b312b1b311d0c3ff2122b48a951f982bd7b7d96dd9c9e22033be722a",
        identity_hex: "010100c12e90ff6b2c228fed73d2c5f1bc59a81526d977be5e8dd56eb6a6fbc5b642ccbbc6f96bd8d6cb7a218ed1852f710228a43635fbf6de1ceb0a6d2c62",
        peer_id: "12D3KooWBKK4BJ3W6vWpo2av2uh7rA5bBTMyt6t9csRsUbvYci4V",
        floor_proof_hex: "0100000000002c7211",
    },
    below_floor_proof_hex: "01000000000006bd61",
    exact_28_proof_hex: "010000000009efa5ec",
};

/// Four more identities with their floor proof.
pub static EXTRA: [IdentityData; 4] = [
    IdentityData {
        node_secret_hex: "010200ea4ae9b6756e035e29e4b4beea94ed3bde47a970338122a5c1851ba91616ca78273858f778feb829fb8c6f8548cde37ba386efd1a7174082e6771e62",
        identity_hex: "0101004a3604bba9a641112ae4db00513674ca4ce45909c9b6270074892bf47fc073654be7a7b479a3d2e730751371542a683444b97d8614129c20e0d10e0e",
        peer_id: "12D3KooWFL7AjqJbaDN2jKiuT7DRX8SGFrrM1HthbbHsPbNLy1wi",
        floor_proof_hex: "0100000000267c1b35",
    },
    IdentityData {
        node_secret_hex: "01020064cde8665781ce829e86ce44b9863eb8a2c8aa62f5d95614a8d988ccc6098a2cc593a16f78dfca745f6612aac055a67310c0880fde33f81d93c00fb4",
        identity_hex: "010100479dbd1a94925bf7702cc101ae3261cc2591b83f09c6e0ec67b05b178682ec059cfb65c62324ed96e40ab8b12a6291862fcb420251eaeec3c3c7ff0b",
        peer_id: "12D3KooWDAo8UytCY6wptiTzZvarZqFBwGbNwzd7sRQoPCHNiART",
        floor_proof_hex: "010000000010570677",
    },
    IdentityData {
        node_secret_hex: "01020092104d8730afa8a356f60a85b30689521e13b925ce8fdf7ce57d6ae936b18ba8800d832f4a37d8a13d40b48ca09e1ac2262838cff2e8bd0019f5fe32",
        identity_hex: "0101000f847910fe112db967e0f443dbc560b27fd95c9ea0e4658277fefa621e6348f973a5b22b7f8726ee0297b9dad269d3f534427bf7ad0b746de8dc5268",
        peer_id: "12D3KooWLEErUQomkZ9dtxTyBbgE2F1mf2MQk7i2xTwi9s1dW77Y",
        floor_proof_hex: "010000000003664fb1",
    },
    IdentityData {
        node_secret_hex: "010200eefb964786f63d282d22d23653bda051cc4b878981669b98eec5c183ae25ff092c9da5498771d0ac7907c0009f14c0c3971b7c8219a620591b900807",
        identity_hex: "010100168c4a03ce295b36816ab709d888a9799e770a4ea998b00ca45d970d2c480eb4f044c40d7e38da9d8c92957b6be27268de8edc8cae66113424a81d96",
        peer_id: "12D3KooWMKMYWLWFMcGmQiCy3t5ABiHa2nmwaoDGSAtRu9c38Fex",
        floor_proof_hex: "0100000000225dd6fc",
    },
];

/// Every identity, `A` and `B` first.
pub static ALL: [&IdentityData; 6] = [&A.keys, &B.keys, &EXTRA[0], &EXTRA[1], &EXTRA[2], &EXTRA[3]];
