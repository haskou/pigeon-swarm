// SPDX-License-Identifier: AGPL-3.0-only
//! Shapes that only one channel of the lint can see, so dropping that channel fails a test (SL-PS796
//! round 2, mutants m6 and m9). Nothing else on a marked line may name a key type.

/// The key appears only as the target of the overloaded-deref adjustment of `holder`: the type of the
/// expression, the binding and the method's generic arguments are all free of key types.
pub fn key_only_in_the_deref_adjustment() -> usize {
    let holder = crate::keys::deref_holder();
    holder.serialize().len() //~ KEY
}

/// The key appears only after the projection is normalized: the declared type walks to the adapter
/// types `Dressed` and `Dress`, neither of which is a key type.
pub type KeyOnlyAfterNormalization = <crate::keys::Dressed as crate::keys::Dress>::Out; //~ KEY
