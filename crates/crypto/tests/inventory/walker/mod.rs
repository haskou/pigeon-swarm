// SPDX-License-Identifier: AGPL-3.0-only
//! Walks the module tree from `lib.rs` and collects the public lines, the
//! scopes of every module, the `pub use` sources and the paths named by public
//! signatures; [`Walker::finish`] resolves the last two once every module is
//! known (a `use` may name a module declared later).
//!
//! Every arm that returns `Ok` without a list line says why it adds no surface.

mod finish;
mod imports;
mod members;
mod signature;

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use syn::ext::IdentExt as _;
use syn::{Attribute, Ident, Item, Visibility};

use super::scope::Scopes;
use super::text::{
    GATED_PREFIX, WrittenPath, compact, is_gated, is_public, self_type_text, test_only,
};
use members::{InherentImpl, TraitImplMembers, inherent_impl_suffix};
use signature::{field_types, fn_line, generics_text, signature_types};

/// A trait impl, kept until every public type and trait is known.
struct TraitImpl {
    /// Module path of the impl.
    module: String,
    /// `impl<..>` parameters and the where clause, as text.
    generics: String,
    where_clause: String,
    /// The trait path as written.
    trait_text: String,
    /// The self type as written.
    self_text: String,
    /// The self type prefixed by the module path of the impl.
    owner: String,
    /// What the impl itself chooses: associated types and member signatures.
    members: TraitImplMembers,
    /// Whether the impl is behind the `test-support` gate.
    gated: bool,
}

/// A public line whose signature names paths that must not resolve to
/// libsignal.
struct Watched {
    module: String,
    line: String,
    signature: String,
}

/// A `pub use`, kept until every module scope is known.
struct Reexport {
    module: String,
    public_path: String,
    source: WrittenPath,
    /// Whether the `pub use` is behind the `test-support` gate.
    gated: bool,
}

pub(super) struct Walker {
    lines: BTreeSet<String>,
    visited: HashSet<PathBuf>,
    /// Names of public types, traits and re-exports, to decide which impls count.
    public_types: HashSet<String>,
    /// Names of every type and trait the crate defines, public or not.
    local_types: HashSet<String>,
    /// Crate paths (`keys::Seed`) of the public types, traits and type
    /// aliases: a private one named in a public signature brings in the trait
    /// impls that name it (`finish`).
    public_paths: HashSet<String>,
    /// Whether the item being read is behind the `test-support` gate, its own
    /// or that of the module or impl that holds it ([`Self::skip`]).
    gated: bool,
    /// Whether the module or impl being read is behind the gate.
    inherited: bool,
    impls: Vec<TraitImpl>,
    watched: Vec<Watched>,
    reexports: Vec<Reexport>,
    scopes: Scopes,
}

fn join(path: &str, name: &str) -> String {
    if path.is_empty() {
        name.to_owned()
    } else {
        format!("{path}::{name}")
    }
}

impl Walker {
    /// An empty walker; [`Self::module`] on `lib.rs` starts the walk.
    pub(super) fn new() -> Self {
        Self {
            lines: BTreeSet::new(),
            visited: HashSet::new(),
            public_types: HashSet::new(),
            local_types: HashSet::new(),
            public_paths: HashSet::new(),
            gated: false,
            inherited: false,
            impls: Vec::new(),
            watched: Vec::new(),
            reexports: Vec::new(),
            scopes: Scopes::default(),
        }
    }

    /// Parses `file` as module `path` and walks its items; `public` says
    /// whether the module is reachable from outside the crate.
    pub(super) fn module(
        &mut self,
        file: &Path,
        path: &str,
        public: bool,
        is_root: bool,
    ) -> Result<(), String> {
        if !self.visited.insert(file.to_path_buf()) {
            return Err(format!("{} is declared twice", file.display()));
        }
        let text = fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
        let parsed = syn::parse_file(&text).map_err(|e| format!("{}: {e}", file.display()))?;
        let dir = if is_root || file.file_name().is_some_and(|n| n == "mod.rs") {
            file.parent().map(Path::to_path_buf)
        } else {
            file.parent().zip(file.file_stem()).map(|(p, s)| p.join(s))
        }
        .ok_or_else(|| format!("{} has no parent directory", file.display()))?;
        self.items(&parsed.items, path, public, &dir)
    }

    fn items(
        &mut self,
        items: &[Item],
        path: &str,
        public: bool,
        dir: &Path,
    ) -> Result<(), String> {
        self.scopes.scope_mut(path);
        for item in items {
            self.item(item, path, public, dir)?;
        }
        Ok(())
    }

    /// Records `line` if the item is `pub`, and watches the paths of its
    /// `signature`; a `pub` item in a private module is an error
    /// (`unreachable_pub` would also stop the build).
    ///
    /// A non-`pub` item returns `Ok` without a line: it cannot be named from
    /// outside the crate.
    fn record(
        &mut self,
        visibility: &Visibility,
        module_public: bool,
        module: &str,
        line: String,
        signature: String,
    ) -> Result<(), String> {
        if !is_public(visibility) {
            return Ok(()); // private or restricted: not nameable from outside the crate
        }
        if !module_public {
            return Err(format!("pub item in a private module: {line}"));
        }
        let line = self.tag(line);
        self.insert_watched(module, line, signature);
        Ok(())
    }

    /// Reads the `cfg` of an item (see [`test_only`]) and remembers whether it
    /// is gated; true when the item is not compiled into the shipped crate.
    pub(super) fn skip(&mut self, attributes: &[Attribute], what: &str) -> Result<bool, String> {
        self.gated = self.inherited || is_gated(attributes);
        test_only(attributes, what)
    }

    /// `line` with the gate prefix when the item being read is gated.
    pub(super) fn tag(&self, line: String) -> String {
        if self.gated {
            format!("{GATED_PREFIX}{line}")
        } else {
            line
        }
    }

    /// Adds a line that is already known to be public.
    fn insert_watched(&mut self, module: &str, line: String, signature: String) {
        self.watched.push(Watched {
            module: module.to_owned(),
            line: line.clone(),
            signature,
        });
        self.lines.insert(line);
    }

    /// Binds a name the module defines, for path resolution.
    ///
    /// Names are stored without `r#`, the form a path may use to name them.
    fn define(&mut self, path: &str, name: &Ident, is_type: bool) {
        let name = name.unraw().to_string();
        if is_type {
            self.local_types.insert(name.clone());
        }
        self.scopes.scope_mut(path).items.insert(name);
    }

    /// Remembers a public type or trait of module `path`, to decide which
    /// impls count.
    fn define_public_type(&mut self, visibility: &Visibility, path: &str, name: &Ident) {
        if is_public(visibility) {
            let name = name.unraw().to_string();
            self.public_paths.insert(join(path, &name));
            self.public_types.insert(name);
        }
    }

    #[expect(clippy::too_many_lines, reason = "one match arm per item kind")]
    fn item(&mut self, item: &Item, path: &str, public: bool, dir: &Path) -> Result<(), String> {
        match item {
            Item::Mod(module) => {
                if self.skip(&module.attrs, "a module")? {
                    // Not compiled into the shipped crate: its file (if it is
                    // not inline) is reached but not read, so it is no orphan.
                    // A test-only module may not declare file modules of its
                    // own: those files stay unreached and fail loudly.
                    if module.content.is_none() {
                        let name = module.ident.unraw().to_string();
                        for candidate in [
                            dir.join(format!("{name}.rs")),
                            dir.join(&name).join("mod.rs"),
                        ] {
                            if candidate.is_file() {
                                self.visited.insert(candidate);
                            }
                        }
                    }
                    return Ok(());
                }
                if let Some(attribute) = module.attrs.iter().find(|a| a.path().is_ident("path")) {
                    return Err(format!(
                        "`#[{}]` on module {} is not allowed: the parser finds module files by name",
                        compact(&attribute.meta),
                        join(path, &module.ident.to_string())
                    ));
                }
                let name = module.ident.unraw().to_string();
                let child = join(path, &name);
                self.scopes.scope_mut(path).modules.insert(name.clone());
                let visible = public && is_public(&module.vis);
                self.record(
                    &module.vis,
                    public,
                    path,
                    format!("mod {child}"),
                    String::new(),
                )?;
                // The items of a gated module are gated.
                let outer = self.inherited;
                self.inherited = self.gated;
                let result = if let Some((_, inner)) = &module.content {
                    self.items(inner, &child, visible, &dir.join(&name))
                } else {
                    let flat = dir.join(format!("{name}.rs"));
                    let nested = dir.join(&name).join("mod.rs");
                    [flat, nested]
                        .into_iter()
                        .find(|candidate| candidate.is_file())
                        .ok_or_else(|| {
                            format!("module {child} has no file under {}", dir.display())
                        })
                        .and_then(|file| self.module(&file, &child, visible, false))
                };
                self.inherited = outer;
                result
            }
            Item::Fn(function) => {
                if self.skip(&function.attrs, "a function")? {
                    return Ok(()); // not compiled into the shipped crate
                }
                self.define(path, &function.sig.ident, false);
                let prefix = if path.is_empty() {
                    String::new()
                } else {
                    format!("{path}::")
                };
                let line = fn_line(&prefix, &function.sig);
                let signature = signature_types(&function.sig);
                self.record(&function.vis, public, path, line, signature)
            }
            Item::Struct(definition) => {
                if self.skip(&definition.attrs, "a struct")? {
                    return Ok(()); // not compiled into the shipped crate
                }
                self.define(path, &definition.ident, true);
                self.define_public_type(&definition.vis, path, &definition.ident);
                let name = join(path, &definition.ident.to_string());
                let generics = generics_text(&definition.generics);
                self.record(
                    &definition.vis,
                    public,
                    path,
                    format!("struct {name}"),
                    generics,
                )?;
                self.fields(&definition.fields, &name, public, path)?;
                self.derive_lines(&definition.vis, &definition.attrs, &name, public)
            }
            Item::Enum(definition) => {
                if self.skip(&definition.attrs, "an enum")? {
                    return Ok(()); // not compiled into the shipped crate
                }
                self.define(path, &definition.ident, true);
                self.define_public_type(&definition.vis, path, &definition.ident);
                let name = join(path, &definition.ident.to_string());
                let generics = generics_text(&definition.generics);
                self.record(
                    &definition.vis,
                    public,
                    path,
                    format!("enum {name}"),
                    generics,
                )?;
                // The variants of a private enum cannot be named from outside.
                if is_public(&definition.vis) && public {
                    for variant in &definition.variants {
                        let mut variant_fields = variant.fields.clone();
                        for field in &mut variant_fields {
                            field.attrs.clear(); // doc comments are not surface
                        }
                        let fields = compact(&variant_fields);
                        let line = self.tag(format!("variant {name}::{}{fields}", variant.ident));
                        self.insert_watched(path, line, field_types(&variant.fields));
                    }
                }
                self.derive_lines(&definition.vis, &definition.attrs, &name, public)
            }
            Item::Trait(definition) => {
                if self.skip(&definition.attrs, "a trait")? {
                    return Ok(()); // not compiled into the shipped crate
                }
                self.define(path, &definition.ident, true);
                self.define_public_type(&definition.vis, path, &definition.ident);
                let name = join(path, &definition.ident.to_string());
                let header = format!(
                    "{} {}",
                    generics_text(&definition.generics),
                    compact(&definition.supertraits)
                );
                self.record(
                    &definition.vis,
                    public,
                    path,
                    format!("trait {name}"),
                    header,
                )?;
                // The members of a private trait cannot be named from outside.
                if is_public(&definition.vis) && public {
                    self.trait_members(&definition.items, &name, path)?;
                }
                Ok(())
            }
            Item::Type(alias) => {
                if self.skip(&alias.attrs, "a type alias")? {
                    return Ok(()); // not compiled into the shipped crate
                }
                self.define(path, &alias.ident, true);
                self.define_public_type(&alias.vis, path, &alias.ident);
                let name = join(path, &alias.ident.to_string());
                let line = format!("type {name}={}", compact(&alias.ty));
                let signature =
                    format!("{} {}", generics_text(&alias.generics), compact(&alias.ty));
                self.define_type_alias(path, alias, &signature);
                self.record(&alias.vis, public, path, line, signature)
            }
            Item::Const(constant) => {
                if self.skip(&constant.attrs, "a const")? {
                    return Ok(()); // not compiled into the shipped crate
                }
                self.define(path, &constant.ident, false);
                let name = join(path, &constant.ident.to_string());
                let ty = compact(&constant.ty);
                self.record(
                    &constant.vis,
                    public,
                    path,
                    format!("const {name}:{ty}"),
                    ty,
                )
            }
            Item::Static(item_static) => {
                if self.skip(&item_static.attrs, "a static")? {
                    return Ok(()); // not compiled into the shipped crate
                }
                self.define(path, &item_static.ident, false);
                let name = join(path, &item_static.ident.to_string());
                let ty = compact(&item_static.ty);
                self.record(
                    &item_static.vis,
                    public,
                    path,
                    format!("static {name}:{ty}"),
                    ty,
                )
            }
            Item::Impl(block) => {
                if self.skip(&block.attrs, "an impl")? {
                    return Ok(()); // not compiled into the shipped crate
                }
                let self_text = self_type_text(&block.self_ty)?;
                let owner = join(path, &self_text);
                if let Some((_, trait_path, _)) = &block.trait_ {
                    let members = Self::trait_impl_members(&block.items, &owner)?;
                    // The line is added in `finish`, once every public type is known.
                    self.impls.push(TraitImpl {
                        module: path.to_owned(),
                        generics: compact(&block.generics),
                        where_clause: compact(&block.generics.where_clause),
                        trait_text: compact(trait_path),
                        self_text,
                        owner,
                        members,
                        gated: self.gated,
                    });
                    return Ok(());
                }
                let header = format!("{} {self_text}", generics_text(&block.generics));
                let inherent = InherentImpl {
                    owner,
                    line_suffix: inherent_impl_suffix(&block.generics),
                    header,
                };
                // The members of a gated impl are gated.
                let outer = self.inherited;
                self.inherited = self.gated;
                let result = self.inherent_impl_members(&block.items, &inherent, public, path);
                self.inherited = outer;
                result
            }
            Item::Use(import) => self.use_item(import, path, public),
            Item::Macro(invocation) => {
                if self.skip(&invocation.attrs, "a macro")? {
                    return Ok(()); // not compiled into the shipped crate
                }
                if invocation.mac.path.is_ident("macro_rules") {
                    return Err(
                        "macro_rules! is not allowed: the parser cannot see what it adds"
                            .to_owned(),
                    );
                }
                Err(format!(
                    "macro in item position: {}",
                    compact(&invocation.mac.path)
                ))
            }
            Item::ExternCrate(declaration) => self.extern_crate(declaration, path),
            other => Err(format!("unsupported item: {}", compact(other))),
        }
    }

    /// Every `.rs` file under the source directory must have been reached.
    pub(super) fn collect_orphans(&self, dir: &Path) -> Result<(), String> {
        for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.is_dir() {
                self.collect_orphans(&path)?;
            } else if path.extension().is_some_and(|ext| ext == "rs")
                && !self.visited.contains(&path)
            {
                return Err(format!("{} is not reachable from lib.rs", path.display()));
            }
        }
        Ok(())
    }
}
