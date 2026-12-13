// SPDX-License-Identifier: AGPL-3.0-only
//! The second pass: re-export lines, trait impl lines and the libsignal check
//! of every public signature, once every module scope is known.

use std::collections::HashSet;

use super::super::libsignal_crates::{ACCEPTED_LINES, names_libsignal, refused_crate};
use super::super::scope::Target;
use super::super::text::{GATED_PREFIX, WrittenPath, macro_in, mentions_any, paths_in};
use super::{TraitImpl, Walker};

/// What the checks of the public signatures have already followed.
struct Trail {
    /// The chain of type aliases being followed, to refuse cycles.
    aliases: Vec<String>,
    /// Trait impls already checked (every surface impl, and every impl a
    /// private type or trait in a public signature brought in), by index in
    /// [`Walker::impls`].
    impls: HashSet<usize>,
    /// For every trait impl, the private local items its header names
    /// ([`Walker::impl_reach`]).
    reach: Vec<Vec<Vec<String>>>,
}

/// The types and bounds a trait impl names, as normalized text.
fn impl_signature(implementation: &TraitImpl) -> String {
    format!(
        "{} {} {} {} {}",
        implementation.generics,
        implementation.where_clause,
        implementation.trait_text,
        implementation.self_text,
        implementation.members.signatures
    )
}

/// The list line of a trait impl that is surface.
fn impl_line(implementation: &TraitImpl) -> String {
    let where_clause = if implementation.where_clause.is_empty() {
        String::new()
    } else {
        format!(" {}", implementation.where_clause)
    };
    let associated_types = if implementation.members.associated_types.is_empty() {
        String::new()
    } else {
        format!("{{{}}}", implementation.members.associated_types.join(";"))
    };
    format!(
        "impl{} {} for {}{where_clause}{associated_types}",
        implementation.generics, implementation.trait_text, implementation.owner
    )
}

impl Walker {
    /// Whether a trait impl is public surface.
    ///
    /// It is when its self type names a public type (`&Seed`, `Box<Seed>`,
    /// `[Seed; 2]`: no wrapper hides an impl), or when the trait is public
    /// and the self type is not a private type of the crate: a blanket
    /// `impl<T> Local for T` or `impl Local for u8` adds methods to types
    /// that callers own.
    fn impl_is_surface(&self, implementation: &TraitImpl) -> bool {
        if mentions_any(&implementation.self_text, &self.public_types) {
            return true;
        }
        let private_types: HashSet<String> = self
            .local_types
            .difference(&self.public_types)
            .cloned()
            .collect();
        mentions_any(&implementation.trait_text, &self.public_types)
            && !mentions_any(&implementation.self_text, &private_types)
    }

    /// Resolves the re-exports, adds the trait impls that are surface, checks
    /// that no public signature reaches libsignal through an alias, and
    /// returns the sorted list.
    pub(in crate::public_inventory::inventory) fn finish(mut self) -> Result<Vec<String>, String> {
        let mut trail = Trail {
            aliases: Vec::new(),
            impls: HashSet::new(),
            reach: self.impl_reach()?,
        };
        for reexport in &self.reexports {
            let target = self.scopes.resolve(&reexport.module, &reexport.source)?;
            let line = format!("use {}={}", reexport.public_path, target.text());
            // A re-exported type alias is checked through to what it names, and an
            // external target against the refused crates; libsignal in any other
            // target is in the line itself, which the libsignal check reads.
            let refused = match &target {
                Target::External(text) => refused_crate(text),
                _ => None,
            };
            if matches!(target, Target::TypeAlias { .. }) || refused.is_some() {
                self.check_target(&reexport.source, &target, &mut trail)
                    .map_err(|e| format!("{e}: {line}"))?;
            }
            self.lines.insert(if reexport.gated {
                format!("{GATED_PREFIX}{line}")
            } else {
                line
            });
        }
        let surface: Vec<usize> = (0..self.impls.len())
            .filter(|&index| self.impl_is_surface(&self.impls[index]))
            .collect();
        for &index in &surface {
            let implementation = &self.impls[index];
            let line = if implementation.gated {
                format!("{GATED_PREFIX}{}", impl_line(implementation))
            } else {
                impl_line(implementation)
            };
            let signature = impl_signature(implementation);
            let module = implementation.module.clone();
            self.insert_watched(&module, line, signature);
        }
        // A surface impl is watched by its own line.
        trail.impls.extend(surface);
        self.check_watched(&mut trail)?;
        if self.lines.is_empty() {
            return Err(
                "the crate has no public items at all; refusing an empty inventory".to_owned(),
            );
        }
        Ok(self.lines.into_iter().collect())
    }

    /// Every path in a public signature is resolved; one that reaches a
    /// libsignal crate (`lp::Timestamp` after `use libsignal as lp;`),
    /// also through a type alias of any visibility or through the impls of a
    /// private type the signature names, fails, and one that cannot be
    /// resolved fails too.
    fn check_watched(&self, trail: &mut Trail) -> Result<(), String> {
        for watched in &self.watched {
            if ACCEPTED_LINES.contains(&watched.line.as_str()) {
                continue;
            }
            self.check_text(&watched.module, &watched.signature, &HashSet::new(), trail)
                .map_err(|e| format!("{e}\n  in the public line: {}", watched.line))?;
        }
        Ok(())
    }

    /// Checks every path of `text`, written in `module`; `parameters` are
    /// generic parameter names of the enclosing alias, which are not paths.
    ///
    /// A macro in type position is refused first: the parser cannot see the
    /// type it expands to, and its tokens are not paths.
    fn check_text(
        &self,
        module: &str,
        text: &str,
        parameters: &HashSet<String>,
        trail: &mut Trail,
    ) -> Result<(), String> {
        if let Some(name) = macro_in(text) {
            return Err(format!(
                "macro `{name}!` in type position: the parser cannot see the type it expands to"
            ));
        }
        for path in paths_in(text) {
            let is_parameter = matches!(path.segments.as_slice(), [only] if !path.leading_colon && parameters.contains(only));
            if is_parameter {
                continue; // a generic parameter of the alias, bound by the caller's path
            }
            let target = self.scopes.resolve(module, &path)?;
            self.check_target(&path, &target, trail)?;
        }
        Ok(())
    }

    /// Refuses a target in a libsignal crate, follows a type alias into its
    /// definition, and follows a private local item into the trait impls that
    /// name it.
    fn check_target(
        &self,
        path: &WrittenPath,
        target: &Target,
        trail: &mut Trail,
    ) -> Result<(), String> {
        match target {
            Target::External(text) if names_libsignal(text) => Err(format!(
                "names libsignal through `{}` -> {text}",
                path.text()
            )),

            Target::TypeAlias { module, name } => {
                let key = target.text();
                if trail.aliases.contains(&key) {
                    return Err(format!("type alias cycle through {key}"));
                }
                let definition = self
                    .scopes
                    .modules
                    .get(module)
                    .and_then(|scope| scope.type_aliases.get(name))
                    .ok_or_else(|| format!("type alias {key} has no definition"))?;
                trail.aliases.push(key.clone());
                let checked =
                    self.check_text(module, &definition.text, &definition.parameters, trail);
                trail.aliases.pop();
                checked.map_err(|e| format!("{e} (through the type alias {key})"))
            }
            Target::Local(segments) => self.check_impls_naming(segments, trail),
            Target::External(text) => refused_crate(text).map_or(Ok(()), |crate_name| {
                Err(format!(
                    "names the refused crate `{crate_name}` through `{}` -> {text}",
                    path.text()
                ))
            }),
            // `Self` is named by the impl or trait line.
            Target::SelfType => Ok(()),
        }
    }

    /// A private type or trait of the crate named in a public signature
    /// brings in the trait impls that name it, although no impl line lists
    /// them: a caller reaches their associated types through a projection
    /// (`<Private as Tr>::Item`) and their methods through a value
    /// (`-> Private` with `impl Deref for Private`). Each such impl is checked
    /// like a public signature, once. A public item's impls are surface or
    /// unreachable already, so it brings in nothing.
    fn check_impls_naming(&self, target: &[String], trail: &mut Trail) -> Result<(), String> {
        for index in 0..self.impls.len() {
            let names_target = trail.reach[index]
                .iter()
                .any(|segments| target.starts_with(segments));
            if !names_target || trail.impls.contains(&index) {
                continue; // does not name the private item, or already checked
            }
            trail.impls.insert(index);
            let implementation = &self.impls[index];
            self.check_text(
                &implementation.module,
                &impl_signature(implementation),
                &HashSet::new(),
                trail,
            )
            .map_err(|e| {
                format!(
                    "{e} (through `impl {} for {}`, which the public signature reaches through the private `{}`)",
                    implementation.trait_text,
                    implementation.self_text,
                    target.join("::")
                )
            })?;
        }
        Ok(())
    }

    /// For every trait impl, the private local items its trait or self type
    /// names, through type aliases of any visibility (`impl Tr for P` with
    /// `type P = Private;` names `Private`).
    fn impl_reach(&self) -> Result<Vec<Vec<Vec<String>>>, String> {
        self.impls
            .iter()
            .map(|implementation| {
                let header = format!("{} {}", implementation.trait_text, implementation.self_text);
                let mut found = Vec::new();
                self.private_items_in(
                    &implementation.module,
                    &header,
                    &HashSet::new(),
                    &mut Vec::new(),
                    &mut found,
                )
                .map_err(|e| format!("{e}\n  in the impl header: impl {header}"))?;
                Ok(found)
            })
            .collect()
    }

    /// Adds to `found` every private local item that a path of `text`
    /// (written in `module`) resolves to, following type aliases; `aliases`
    /// is the chain being followed, to refuse cycles.
    fn private_items_in(
        &self,
        module: &str,
        text: &str,
        parameters: &HashSet<String>,
        aliases: &mut Vec<String>,
        found: &mut Vec<Vec<String>>,
    ) -> Result<(), String> {
        for path in paths_in(text) {
            let is_parameter = matches!(path.segments.as_slice(), [only] if !path.leading_colon && parameters.contains(only));
            if is_parameter {
                continue; // a generic parameter of the alias
            }
            let resolved = self.scopes.resolve(module, &path)?;
            match &resolved {
                Target::Local(segments)
                    if !segments.is_empty()
                        && !self.public_paths.contains(&segments.join("::")) =>
                {
                    found.push(segments.clone());
                }
                Target::TypeAlias { module, name } => {
                    let key = resolved.text();
                    if aliases.contains(&key) {
                        return Err(format!("type alias cycle through {key}"));
                    }
                    let definition = self
                        .scopes
                        .modules
                        .get(module)
                        .and_then(|scope| scope.type_aliases.get(name))
                        .ok_or_else(|| format!("type alias {key} has no definition"))?;
                    aliases.push(key);
                    let followed = self.private_items_in(
                        module,
                        &definition.text,
                        &definition.parameters,
                        aliases,
                        found,
                    );
                    aliases.pop();
                    followed?;
                }
                // A public item's impls are surface or unreachable; `Self`
                // and another crate are not items of this crate.
                Target::Local(_) | Target::SelfType | Target::External(_) => {}
            }
        }
        Ok(())
    }
}
