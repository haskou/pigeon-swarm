// SPDX-License-Identifier: AGPL-3.0-only
//! The members of traits, impls, structs and the derives of a type.
//!
//! Every arm that returns `Ok` without a list line says why it adds no surface.

use syn::{Attribute, Fields, Generics, ImplItem, TraitItem, Visibility};

use super::super::text::{compact, derives, is_public};
use super::Walker;
use super::signature::{fn_line, generics_text, signature_types};

/// The parts of a trait impl that the impl, not the trait, decides.
pub(super) struct TraitImplMembers {
    /// `type Name=Type` of every associated type, sorted; part of the impl line.
    pub(super) associated_types: Vec<String>,
    /// The types every member names, watched when the impl is surface.
    pub(super) signatures: String,
}

/// What an inherent impl block gives each of its member lines.
pub(super) struct InherentImpl {
    /// The self type prefixed by the module path of the impl.
    pub(super) owner: String,
    /// ` in impl<..> where ..` when the impl has generics or a where clause,
    /// otherwise empty ([`inherent_impl_suffix`]).
    pub(super) line_suffix: String,
    /// The impl generics and the self type, watched with every member.
    pub(super) header: String,
}

/// The impl's own parameters and bounds, appended to every member line
/// (` in impl<T:Clone> where T:Send`): the self type `W<T>` alone does not
/// say which `T` the methods exist for, so a changed bound changes the line.
/// Empty for an impl without generics, so those lines carry no suffix.
pub(super) fn inherent_impl_suffix(generics: &Generics) -> String {
    let parameters = compact(generics);
    let where_clause = compact(&generics.where_clause);
    match (parameters.is_empty(), where_clause.is_empty()) {
        (true, true) => String::new(),
        (_, true) => format!(" in impl{parameters}"),
        (_, false) => format!(" in impl{parameters} {where_clause}"),
    }
}

impl Walker {
    /// Lists every member of a public trait and watches the paths it names.
    pub(super) fn trait_members(
        &mut self,
        members: &[TraitItem],
        name: &str,
        path: &str,
    ) -> Result<(), String> {
        for member in members {
            let (text, signature) = match member {
                TraitItem::Fn(function) => (compact(&function.sig), signature_types(&function.sig)),
                TraitItem::Type(ty) => (
                    format!("type {}", ty.ident),
                    format!(
                        "{} {} {}",
                        generics_text(&ty.generics),
                        compact(&ty.bounds),
                        ty.default
                            .as_ref()
                            .map(|(_, default)| compact(default))
                            .unwrap_or_default()
                    ),
                ),
                TraitItem::Const(constant) => {
                    let ty = compact(&constant.ty);
                    (format!("const {}:{ty}", constant.ident), ty)
                }
                TraitItem::Macro(invocation) => {
                    return Err(format!(
                        "macro in a trait: {}",
                        compact(&invocation.mac.path)
                    ));
                }
                // `TraitItem` is non-exhaustive (`Verbatim` and future kinds).
                other => {
                    return Err(format!("unsupported trait item: {}", compact(other)));
                }
            };
            let line = self.tag(format!("trait-item {name}::{text}"));
            self.insert_watched(path, line, signature);
        }
        Ok(())
    }

    /// What a trait impl chooses for itself, and refuses the member kinds the
    /// parser cannot see through.
    ///
    /// The trait fixes the method and constant signatures, but the impl picks
    /// its associated types (`type Item = ..`), which reach callers through
    /// `<S as Iterator>::Item`. So the associated types go into the
    /// impl line, and every member's types are watched like a public signature
    /// when the impl is surface.
    pub(super) fn trait_impl_members(
        members: &[ImplItem],
        owner: &str,
    ) -> Result<TraitImplMembers, String> {
        let mut associated_types = Vec::new();
        let mut signatures = Vec::new();
        for member in members {
            match member {
                ImplItem::Fn(method) => signatures.push(signature_types(&method.sig)),
                ImplItem::Const(constant) => signatures.push(compact(&constant.ty)),
                ImplItem::Type(alias) => {
                    let ty = compact(&alias.ty);
                    associated_types.push(format!("type {}={ty}", alias.ident));
                    signatures.push(format!("{} {ty}", generics_text(&alias.generics)));
                }
                ImplItem::Macro(invocation) => {
                    return Err(format!(
                        "macro in the impl of {owner}: {}",
                        compact(&invocation.mac.path)
                    ));
                }
                // `ImplItem` is non-exhaustive (`Verbatim` and future kinds).
                other => {
                    return Err(format!(
                        "unsupported item in the impl of {owner}: {}",
                        compact(other)
                    ));
                }
            }
        }
        associated_types.sort();
        Ok(TraitImplMembers {
            associated_types,
            signatures: signatures.join(" "),
        })
    }

    /// Records every public method and constant of an inherent impl.
    pub(super) fn inherent_impl_members(
        &mut self,
        members: &[ImplItem],
        block: &InherentImpl,
        public: bool,
        path: &str,
    ) -> Result<(), String> {
        let InherentImpl {
            owner,
            line_suffix,
            header,
        } = block;
        for member in members {
            match member {
                ImplItem::Fn(method) => {
                    if self.skip(&method.attrs, "a method")? {
                        continue; // not compiled into the shipped crate
                    }
                    let line = format!(
                        "{}{line_suffix}",
                        fn_line(&format!("{owner}::"), &method.sig)
                    );
                    let signature = format!("{header} {}", signature_types(&method.sig));
                    self.record(&method.vis, public, path, line, signature)?;
                }
                ImplItem::Const(constant) => {
                    if self.skip(&constant.attrs, "an associated const")? {
                        continue; // not compiled into the shipped crate
                    }
                    let ty = compact(&constant.ty);
                    let line = format!("const {owner}::{}:{ty}{line_suffix}", constant.ident);
                    self.record(&constant.vis, public, path, line, format!("{header} {ty}"))?;
                }
                ImplItem::Type(alias) => {
                    return Err(format!(
                        "associated type in an inherent impl of {owner}: {}",
                        alias.ident
                    ));
                }
                ImplItem::Macro(invocation) => {
                    return Err(format!(
                        "macro in the impl of {owner}: {}",
                        compact(&invocation.mac.path)
                    ));
                }
                // `ImplItem` is non-exhaustive (`Verbatim` and future kinds).
                other => {
                    return Err(format!(
                        "unsupported item in the impl of {owner}: {}",
                        compact(other)
                    ));
                }
            }
        }
        Ok(())
    }

    /// Records every public field of `owner` and watches its type.
    pub(super) fn fields(
        &mut self,
        fields: &Fields,
        owner: &str,
        public: bool,
        path: &str,
    ) -> Result<(), String> {
        for (index, field) in fields.iter().enumerate() {
            let name = field
                .ident
                .as_ref()
                .map_or_else(|| index.to_string(), ToString::to_string);
            let ty = compact(&field.ty);
            self.record(
                &field.vis,
                public,
                path,
                format!("field {owner}.{name}:{ty}"),
                ty,
            )?;
        }
        Ok(())
    }

    /// Lists every derived trait of a public type.
    pub(super) fn derive_lines(
        &mut self,
        visibility: &Visibility,
        attributes: &[Attribute],
        name: &str,
        public: bool,
    ) -> Result<(), String> {
        let derived = derives(attributes)?;
        // A derive on a type that cannot be named from outside adds no surface.
        if !is_public(visibility) || !public {
            return Ok(());
        }
        for trait_name in derived {
            let line = self.tag(format!("derive {trait_name} for {name}"));
            self.lines.insert(line);
        }
        Ok(())
    }
}
