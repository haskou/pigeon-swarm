// SPDX-License-Identifier: AGPL-3.0-only
//! The bindings path resolution follows: `use` and `extern crate` items (and
//! the re-exports a `pub use` adds), and type alias definitions.

use syn::ext::IdentExt as _;
use syn::{GenericParam, ItemExternCrate, ItemType, ItemUse, UseTree};

use super::super::scope::{Binding, TypeAliasDefinition, bindings};
use super::super::text::{WrittenPath, is_public};
use super::{Reexport, Walker, join};

/// The public name and the source of a single-item `pub use` tree.
///
/// # Errors
///
/// A glob (`*`) or a group (`{..}`): the parser cannot list what they bring in.
fn reexport(tree: &UseTree, mut source: WrittenPath) -> Result<(String, WrittenPath), String> {
    match tree {
        UseTree::Path(segment) => {
            source.segments.push(segment.ident.unraw().to_string());
            reexport(&segment.tree, source)
        }
        UseTree::Name(name) => {
            source.segments.push(name.ident.unraw().to_string());
            Ok((name.ident.unraw().to_string(), source))
        }
        UseTree::Rename(rename) => {
            source.segments.push(rename.ident.unraw().to_string());
            Ok((rename.rename.unraw().to_string(), source))
        }
        UseTree::Glob(_) => Err(format!(
            "pub use with a glob is not allowed: {}::*",
            source.text()
        )),
        UseTree::Group(_) => Err(format!(
            "pub use with a group is not allowed (one pub use per item): {}::{{..}}",
            source.text()
        )),
    }
}

impl Walker {
    /// Binds every name of a `use` for resolution; a `pub use` also becomes a
    /// re-export line in [`Self::finish`].
    pub(super) fn use_item(
        &mut self,
        import: &ItemUse,
        path: &str,
        public: bool,
    ) -> Result<(), String> {
        if self.skip(&import.attrs, "a use")? {
            return Ok(()); // not compiled into the shipped crate
        }
        let root = WrittenPath {
            leading_colon: import.leading_colon.is_some(),
            segments: Vec::new(),
        };
        let mut found = Vec::new();
        bindings(&import.tree, &root, &mut found)?;
        let scope = self.scopes.scope_mut(path);
        for binding in found {
            match binding {
                Binding::Name {
                    name: Some(name),
                    source,
                } if source.leading_colon || source.segments != [name.as_str()] => {
                    scope.aliases.insert(name, source);
                }
                // `use serde;` or `pub use Thing;` names something from outside the
                // module (an extern crate, a glob import) under the same name;
                // binding it to itself would be a cycle, so the outer name is used.
                // `use Trait as _` brings the trait's methods into scope but binds no name.
                Binding::Name { .. } => {}
                Binding::Glob(source) => scope.globs.push(source),
            }
        }
        if !is_public(&import.vis) {
            // A private or restricted `use` only binds names inside the crate;
            // paths that go through it are resolved and checked.
            return Ok(());
        }
        let (name, source) = reexport(&import.tree, root)?;
        let public_path = join(path, &name);
        if !public {
            return Err(format!(
                "pub item in a private module: use {public_path}={}",
                source.text()
            ));
        }
        self.public_types.insert(name);
        self.reexports.push(Reexport {
            module: path.to_owned(),
            public_path,
            source,
            gated: self.gated,
        });
        Ok(())
    }

    /// A private `extern crate` only binds a name inside the crate (resolved
    /// like a `use`); it adds no surface. A public one re-exports a whole
    /// crate, which no list line could pin, so it is refused.
    pub(super) fn extern_crate(
        &mut self,
        declaration: &ItemExternCrate,
        path: &str,
    ) -> Result<(), String> {
        if self.skip(&declaration.attrs, "an extern crate")? {
            return Ok(()); // not compiled into the shipped crate
        }
        if is_public(&declaration.vis) {
            return Err(format!(
                "pub extern crate is not allowed (it re-exports a whole crate): {}",
                declaration.ident
            ));
        }
        let source = if declaration.ident == "self" {
            WrittenPath {
                leading_colon: false,
                segments: vec!["crate".to_owned()],
            }
        } else {
            WrittenPath {
                leading_colon: true,
                segments: vec![declaration.ident.unraw().to_string()],
            }
        };
        let name = declaration
            .rename
            .as_ref()
            .map_or(&declaration.ident, |(_, rename)| rename)
            .unraw()
            .to_string();
        // `extern crate x as _` links the crate but binds no name.
        if name != "_" {
            self.scopes.scope_mut(path).aliases.insert(name, source);
        }
        Ok(())
    }

    /// Records what a type alias of any visibility stands for, so a public
    /// path through it is followed (`type Ts = lp::Timestamp; pub fn f() -> Ts`).
    /// `text` is the alias's generics and type, as normalized text.
    pub(super) fn define_type_alias(&mut self, path: &str, alias: &ItemType, text: &str) {
        let parameters = alias
            .generics
            .params
            .iter()
            .filter_map(|parameter| match parameter {
                GenericParam::Type(ty) => Some(ty.ident.unraw().to_string()),
                GenericParam::Const(constant) => Some(constant.ident.unraw().to_string()),
                GenericParam::Lifetime(_) => None, // never scanned as a path
            })
            .collect();
        self.scopes.scope_mut(path).type_aliases.insert(
            alias.ident.unraw().to_string(),
            TypeAliasDefinition {
                parameters,
                text: text.to_owned(),
            },
        );
    }
}
