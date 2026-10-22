// SPDX-License-Identifier: AGPL-3.0-only
//! The names each module of the crate binds, and the resolution of a path
//! through them (`self::`, `super::`, `crate::` and every `use` alias, private
//! ones included) to where it really points.
//!
//! The inventory resolves every `pub use` source and every path in a public
//! signature, so `use libsignal_protocol as lp; pub use self::lp::Timestamp;`
//! is seen as a re-export of `libsignal_protocol::Timestamp` (PS-134). A path
//! that cannot be resolved is an error, never a pass.

use std::collections::{HashMap, HashSet};

use syn::UseTree;
use syn::ext::IdentExt as _;

use super::text::WrittenPath;

/// The longest chain of aliases followed before the resolution is refused (a
/// cycle such as `use a as b; use b as a;` would otherwise never end).
const MAX_ALIAS_DEPTH: usize = 32;

/// Where a path points once every alias is followed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Target {
    /// Inside this crate: the segments from the crate root.
    Local(Vec<String>),
    /// A type alias of this crate (any visibility), which names other paths:
    /// the caller checks its definition ([`Scope::type_aliases`]).
    TypeAlias {
        /// Module path of the alias (`""` is the crate root).
        module: String,
        /// The alias name, without `r#`.
        name: String,
    },
    /// `Self`: the type of the surrounding impl or trait, which the impl or
    /// trait line itself names.
    SelfType,
    /// Outside this crate: an extern crate, a prelude name or a generic
    /// parameter. The text is the path rooted at the crate name (with the
    /// leading `::` if it was written), so a libsignal crate shows by name.
    External(String),
}

impl Target {
    /// The target as text: `crate::a::B` or the external path.
    pub(super) fn text(&self) -> String {
        match self {
            Self::Local(segments) if segments.is_empty() => "crate".to_owned(),
            Self::Local(segments) => format!("crate::{}", segments.join("::")),
            Self::TypeAlias { module, name } if module.is_empty() => format!("crate::{name}"),
            Self::TypeAlias { module, name } => format!("crate::{module}::{name}"),
            Self::SelfType => "Self".to_owned(),
            Self::External(text) => text.clone(),
        }
    }

    fn join(self, rest: &[String]) -> Self {
        match self {
            Self::Local(mut segments) => {
                segments.extend(rest.iter().cloned());
                Self::Local(segments)
            }
            // A projection through an alias or `Self` (`Ts::Assoc`) is checked
            // as the alias or `Self` itself.
            alias_or_self @ (Self::TypeAlias { .. } | Self::SelfType) => alias_or_self,
            Self::External(text) if rest.is_empty() => Self::External(text),
            Self::External(text) => Self::External(format!("{text}::{}", rest.join("::"))),
        }
    }
}

/// The names one module binds.
#[derive(Default)]
pub(super) struct Scope {
    /// Child modules.
    pub(super) modules: HashSet<String>,
    /// Items defined here (types, traits, functions, constants, statics).
    pub(super) items: HashSet<String>,
    /// `use` and `extern crate` bindings of any visibility: name -> source.
    pub(super) aliases: HashMap<String, WrittenPath>,
    /// Sources of glob imports: any unknown name might come from them.
    pub(super) globs: Vec<WrittenPath>,
    /// Type aliases defined here (also listed in `items`): name -> definition.
    pub(super) type_aliases: HashMap<String, TypeAliasDefinition>,
}

/// What a type alias stands for, so a path through it can be checked.
pub(super) struct TypeAliasDefinition {
    /// The alias's own generic parameter names, which are not paths.
    pub(super) parameters: HashSet<String>,
    /// The aliased type and the generics, as normalized text.
    pub(super) text: String,
}

/// One name a `use` tree binds, or a glob it imports.
pub(super) enum Binding {
    /// `name` refers to `source`; `name` is `None` for `as _`.
    Name {
        name: Option<String>,
        source: WrittenPath,
    },
    /// Every public name of `source`.
    Glob(WrittenPath),
}

/// Every binding of a `use` tree, groups expanded.
///
/// # Errors
///
/// `self` outside a group, which binds nothing nameable.
pub(super) fn bindings(
    tree: &UseTree,
    prefix: &WrittenPath,
    out: &mut Vec<Binding>,
) -> Result<(), String> {
    let extend = |name: String| {
        let mut path = prefix.clone();
        path.segments.push(name);
        path
    };
    match tree {
        UseTree::Path(segment) => bindings(
            &segment.tree,
            &extend(segment.ident.unraw().to_string()),
            out,
        ),
        UseTree::Name(name) if name.ident == "self" => {
            // `use a::b::{self}` binds `b`.
            let last = prefix
                .segments
                .last()
                .ok_or_else(|| "`use self` binds nothing".to_owned())?;
            out.push(Binding::Name {
                name: Some(last.clone()),
                source: prefix.clone(),
            });
            Ok(())
        }
        UseTree::Name(name) => {
            out.push(Binding::Name {
                name: Some(name.ident.unraw().to_string()),
                source: extend(name.ident.unraw().to_string()),
            });
            Ok(())
        }
        UseTree::Rename(rename) => {
            let source = if rename.ident == "self" {
                prefix.clone()
            } else {
                extend(rename.ident.unraw().to_string())
            };
            let name = (rename.rename != "_").then(|| rename.rename.unraw().to_string());
            out.push(Binding::Name { name, source });
            Ok(())
        }
        UseTree::Glob(_) => {
            out.push(Binding::Glob(prefix.clone()));
            Ok(())
        }
        UseTree::Group(group) => {
            for inner in &group.items {
                bindings(inner, prefix, out)?;
            }
            Ok(())
        }
    }
}

/// The scopes of every module of the crate, keyed by module path (`""` is the
/// crate root, `"a::b"` a nested module).
#[derive(Default)]
pub(super) struct Scopes {
    pub(super) modules: HashMap<String, Scope>,
}

impl Scopes {
    /// The scope of `module`, created on first use.
    pub(super) fn scope_mut(&mut self, module: &str) -> &mut Scope {
        self.modules.entry(module.to_owned()).or_default()
    }

    /// Resolves `path`, written in module `module`, to its target.
    ///
    /// # Errors
    ///
    /// `super` above the root, a name that no module binds, a name that might
    /// come from a glob import, or an alias chain deeper than
    /// [`MAX_ALIAS_DEPTH`].
    pub(super) fn resolve(&self, module: &str, path: &WrittenPath) -> Result<Target, String> {
        self.resolve_at(module, path, 0)
            .map_err(|e| format!("cannot resolve `{}` in module `{module}`: {e}", path.text()))
    }

    fn resolve_at(&self, module: &str, path: &WrittenPath, depth: usize) -> Result<Target, String> {
        if depth > MAX_ALIAS_DEPTH {
            return Err("alias chain too deep (a cycle?)".to_owned());
        }
        if path.leading_colon {
            return Ok(Target::External(path.text()));
        }
        let mut current = split(module);
        let mut rest = path.segments.as_slice();
        match rest.first().map(String::as_str) {
            None => return Err("empty path".to_owned()),
            Some("crate") => {
                current.clear();
                rest = &rest[1..];
            }
            Some("self") => rest = &rest[1..],
            Some("super") => {
                while rest.first().is_some_and(|segment| segment == "super") {
                    current.pop().ok_or("`super` above the crate root")?;
                    rest = &rest[1..];
                }
            }
            Some("Self") => return Ok(Target::SelfType),
            Some(first) => {
                if !self.binds(module, first) {
                    return self.unbound(module, path);
                }
            }
        }
        self.walk(current, rest, depth)
    }

    /// Follows `rest` from module `current` down to its target.
    fn walk(
        &self,
        mut current: Vec<String>,
        rest: &[String],
        depth: usize,
    ) -> Result<Target, String> {
        for (index, name) in rest.iter().enumerate() {
            let key = current.join("::");
            let scope = self
                .modules
                .get(&key)
                .ok_or_else(|| format!("no module `{key}`"))?;
            if scope.modules.contains(name) {
                current.push(name.clone());
            } else if let Some(source) = scope.aliases.get(name) {
                let target = self.resolve_at(&key, source, depth + 1)?;
                return self.continue_from(target, &rest[index + 1..], depth + 1);
            } else if scope.type_aliases.contains_key(name) {
                return Ok(Target::TypeAlias {
                    module: key,
                    name: name.clone(),
                });
            } else if scope.items.contains(name) {
                current.extend(rest[index..].iter().cloned());
                return Ok(Target::Local(current));
            } else if scope.globs.is_empty() {
                return Err(format!("module `{key}` binds no `{name}`"));
            } else {
                return Err(format!(
                    "`{name}` is not bound in module `{key}` and might come from a glob import"
                ));
            }
        }
        Ok(Target::Local(current))
    }

    /// After an alias: keeps walking if it points to a local module.
    fn continue_from(
        &self,
        target: Target,
        rest: &[String],
        depth: usize,
    ) -> Result<Target, String> {
        match target {
            Target::Local(segments)
                if !rest.is_empty() && self.modules.contains_key(&segments.join("::")) =>
            {
                self.walk(segments, rest, depth)
            }
            other => Ok(other.join(rest)),
        }
    }

    /// Whether `module` binds `name` itself (module, item or alias).
    fn binds(&self, module: &str, name: &str) -> bool {
        self.modules.get(module).is_some_and(|scope| {
            scope.modules.contains(name)
                || scope.items.contains(name)
                || scope.aliases.contains_key(name)
        })
    }

    /// A first segment the module does not bind is an extern crate, a prelude
    /// name or a generic parameter, unless a glob import could bind it.
    fn unbound(&self, module: &str, path: &WrittenPath) -> Result<Target, String> {
        match self.modules.get(module) {
            Some(scope) if !scope.globs.is_empty() => Err(format!(
                "`{}` might come from a glob import in module `{module}`",
                path.segments.first().map_or("", String::as_str)
            )),
            Some(_) => Ok(Target::External(path.text())),
            None => Err(format!("no module `{module}`")),
        }
    }
}

fn split(module: &str) -> Vec<String> {
    if module.is_empty() {
        Vec::new()
    } else {
        module.split("::").map(str::to_owned).collect()
    }
}
