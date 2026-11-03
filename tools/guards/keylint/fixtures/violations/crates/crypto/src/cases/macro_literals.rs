// SPDX-License-Identifier: AGPL-3.0-only
//! Struct literals of a key type between the tokens of a macro (PS-439): `assert!`, `vec!`, a
//! standard macro around the `kem` pair, a literal through a type alias, `Self` in an impl of the pair
//! type, a pass-through `pass!` macro, and a field value built by `try_into`.
//!
//! The key-type lint judges the types the compiler assigned after expansion. The reporter fires once
//! per source line on any key-typed node, so an opener line with no other key-typed node on it
//! isolates the literal node. Every reported line carries a marker and no other line does. L1-L4 and
//! L6-L7 take their key values as parameters, and the signature that must name those types is marked
//! too. L5's associated function takes no `self`, so its signature names no key type. L5 reports five
//! lines: the impl header, the `vec!` line, the `Self` opener, and the two field lines.
//!
//! The clean cases at the end stay silent: macros whose tokens hold no key type, a local type that
//! only shares the name `KeyPair`, and tokens `stringify!` turns into a string.

use crate::keys;
use libsignal_core::curve::{KeyPair, PrivateKey, PublicKey};
use libsignal_protocol::kem;

fn wrap<T>(value: T) -> T {
    value
}

// L1: the literal is the condition of `assert!`, read through a field.
pub fn l1_assert_literal(public_key: PublicKey, private_key: PrivateKey) { //~ KEY
    assert!(
        wrap( //~ KEY
            KeyPair { //~ KEY
                public_key, //~ KEY
                private_key, //~ KEY
            }
        )
        .public_key
        .0
        .is_empty()
    );
}

// L2: the literal is the element of `vec!`.
pub fn l2_vec_literal(public_key: PublicKey, private_key: PrivateKey) -> usize { //~ KEY
    vec![ //~ KEY
        KeyPair { //~ KEY
            public_key, //~ KEY
            private_key, //~ KEY
        },
    ]
    .len()
}

// L3: the `kem` pair, whose secret field is `secret_key`, in a standard macro.
pub fn l3_kem_literal_in_a_std_macro(public_key: kem::PublicKey, secret_key: kem::SecretKey) { //~ KEY
    assert!(
        wrap( //~ KEY
            kem::KeyPair { //~ KEY
                public_key, //~ KEY
                secret_key, //~ KEY
            }
        )
        .public_key
        .bytes
        .is_empty()
    );
}

// L4: a literal through a type alias, in a macro. The alias declaration names the key type, so it is
// reported too.
type Pair = KeyPair; //~ KEY

pub fn l4_alias_literal_in_a_macro(public_key: PublicKey, private_key: PrivateKey) -> usize { //~ KEY
    vec![ //~ KEY
        Pair { //~ KEY
            public_key, //~ KEY
            private_key, //~ KEY
        },
    ]
    .len()
}

// L5: `Self` in an impl of the pair type. The associated function takes no `self`, so the impl header
// and the literal are not the only reported lines: L5 reports five of them, the impl header, the
// `vec!` line, the `Self` opener, and the two fields.
trait SelfLiteral {
    fn self_literal();
}

impl SelfLiteral for KeyPair { //~ KEY
    fn self_literal() {
        let _pairs = vec![ //~ KEY
            Self { //~ KEY
                public_key: keys::leak_public(), //~ KEY
                private_key: PrivateKey([0; 32]), //~ KEY
            },
        ];
    }
}

// L6: a pass-through macro from a sibling case around `wrap(KeyPair { .. })`.
pub fn l6_pass_through_macro(public_key: PublicKey, private_key: PrivateKey) { //~ KEY
    let _pair = super::macros::pass!(wrap( //~ KEY
        KeyPair { //~ KEY
            public_key, //~ KEY
            private_key, //~ KEY
        }
    ));
}

// L7: a field value parsed from bytes inside the literal.
pub fn l7_field_from_bytes(bytes: &[u8], private_key: PrivateKey) { //~ KEY
    assert!(
        wrap( //~ KEY
            KeyPair { //~ KEY
                public_key: bytes.try_into().unwrap(), //~ KEY
                private_key, //~ KEY
            }
        )
        .public_key
        .0
        .is_empty()
    );
}

// L8: a block and a local struct: no key type anywhere.
pub fn l8_plain_macros(a: u8) -> usize {
    assert!({ let x = 1; x == 1 });
    struct Other {
        a: u8,
    }
    vec![Other { a }].len()
}

// L9: a local type that only shares the name, in a private module.
mod l9_lookalikes {
    pub struct KeyPair {
        pub a: u8,
        pub b: u8,
    }

    pub fn build(a: u8, b: u8) -> bool {
        assert!(KeyPair { a, b }.a == a);
        true
    }
}

// L10: the tokens of `stringify!` are a string, never code.
pub fn l10_stringify_tokens() -> &'static str {
    stringify!(KeyPair { a, b })
}
