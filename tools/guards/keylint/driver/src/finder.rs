// SPDX-License-Identifier: AGPL-3.0-only
//! Does a type, or anything that contains types, reach a key type? Every type is walked (`Ty::walk`:
//! generic arguments, references, tuples, arrays, function pointers, trait objects, closure and
//! coroutine arguments) as the compiler recorded it and again after normalization with opaque types
//! revealed, so `Option<KeyPair>`, `Result<PublicKey, _>` and an `impl Trait` that hides a key all count.

use rustc_hir::def_id::DefId;
use rustc_middle::ty::{
    self, GenericArgKind, Ty, TyCtxt, TypeVisitable, TypeVisitableExt, TypeVisitor, TypingEnv,
    Unnormalized,
};
use std::collections::HashSet;
use std::ops::ControlFlow;

/// What the finder concluded about a value.
pub enum Finding<'tcx> {
    /// Nothing in it reaches a key type.
    Clean,
    /// This type, found while walking, is a key type.
    Key(Ty<'tcx>),
    /// The type could not be normalized: the lint cannot know what it holds, so this is an error.
    CannotNormalize(Ty<'tcx>),
}

/// The key types of the unit being compiled, as definitions.
pub struct Finder {
    keys: HashSet<DefId>,
}

/// Collects the outermost types of a value; the walk of each one happens in [`Finder::first_key`].
struct OutermostTypes<'tcx> {
    types: Vec<Ty<'tcx>>,
}

impl<'tcx> TypeVisitor<TyCtxt<'tcx>> for OutermostTypes<'tcx> {
    type Result = ControlFlow<()>;

    fn visit_ty(&mut self, ty: Ty<'tcx>) -> Self::Result {
        self.types.push(ty);
        ControlFlow::Continue(())
    }
}

impl Finder {
    /// A finder for these key type definitions.
    pub fn new(keys: HashSet<DefId>) -> Self {
        Self { keys }
    }

    /// True when no key type resolves in this unit (a crate that does not depend on libsignal).
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The first key type that walking `ty` reaches. An opaque type met on the way (`impl Trait`) is
    /// revealed to its hidden type and walked as well: the compiler records a rigid opaque in the
    /// results of a body, and normalization leaves a rigid alias alone.
    fn first_key<'tcx>(&self, tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> Option<Ty<'tcx>> {
        let mut pending = vec![ty];
        let mut visited: HashSet<Ty<'tcx>> = HashSet::new();
        while let Some(current) = pending.pop() {
            if !visited.insert(current) {
                continue;
            }
            for argument in current.walk() {
                let GenericArgKind::Type(inner) = argument.kind() else {
                    continue;
                };
                match inner.kind() {
                    ty::Adt(definition, _) if self.keys.contains(&definition.did()) => {
                        return Some(inner);
                    }
                    ty::Alias(_, alias) => {
                        if let ty::AliasTyKind::Opaque { def_id } = alias.kind {
                            pending.push(
                                tcx.type_of(def_id)
                                    .instantiate(tcx, alias.args)
                                    .skip_normalization(),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
        None
    }

    /// Checks every type inside `value`, raw and normalized in `typing_env`.
    pub fn check<'tcx, T: TypeVisitable<TyCtxt<'tcx>>>(
        &self,
        tcx: TyCtxt<'tcx>,
        typing_env: TypingEnv<'tcx>,
        value: &T,
    ) -> Finding<'tcx> {
        let mut outermost = OutermostTypes { types: Vec::new() };
        let _ = value.visit_with(&mut outermost);
        for ty in outermost.types {
            if let Some(key) = self.first_key(tcx, ty) {
                return Finding::Key(key);
            }
            if ty.has_escaping_bound_vars() {
                continue;
            }
            match tcx.try_normalize_erasing_regions(typing_env, Unnormalized::new(ty)) {
                Ok(normalized) => {
                    if let Some(key) = self.first_key(tcx, normalized) {
                        return Finding::Key(key);
                    }
                }
                Err(_) => return Finding::CannotNormalize(ty),
            }
        }
        Finding::Clean
    }
}
