// SPDX-License-Identifier: AGPL-3.0-only
//! A trait passed as an argument to a macro defined elsewhere: the guard
//! cannot see what the macro writes with it, so the call is refused (PS-367).

other_crate::make_generators!(Wrapper, RngCore);
crate::macros::implement![rand_core::CryptoRng; Wrapper];
implement! { TryRng for Wrapper }
implement!("SeedableRng", Wrapper);
implement!(r#"Rng"#, Wrapper);
implement!(Wrapper, (nested, [Generator]));
implement!("rand_core::RngCore", Wrapper);
implement!("RngCore + Send", Wrapper);
implement!("uses RngCore inside", Wrapper);

fn in_a_body() {
    let _ = other::build!(TryCryptoRng);
}

macro_rules! forwards {
    () => {
        other::implement!(CryptoBlockRng, Wrapper);
    };
}

// Not reported: no trait name in the arguments, a lookalike name or word, and
// a negated group.
other_crate::make_generators!(Wrapper);
implement!(Wrapper, MyRngCore, RngCoreLike, "my_RngCore and RngCore2");
fn negated(a: bool, b: bool) -> bool {
    !(a && b)
}
