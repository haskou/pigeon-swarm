// SPDX-License-Identifier: AGPL-3.0-only
//! The second pass: re-export lines, trait impl lines and the libsignal check
//! of every public signature, once every module scope is known.

use std::collections::HashSet;

use super::super::scope::Target;
use super::super::text::{WrittenPath, mentions_any, paths_in};
use super::{TraitImpl, Walker};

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
    pub(in crate::inventory) fn finish(mut self) -> Result<Vec<String>, String> {
        for reexport in &self.reexports {
            let target = self.scopes.resolve(&reexport.module, &reexport.source)?;
            let line = format!("use {}={}", reexport.public_path, target.text());
            // A re-exported type alias is checked through to what it names; any
            // other target is in the line itself, which the libsignal check reads.
            if matches!(target, Target::TypeAlias { .. }) {
                self.check_target(&reexport.source, &target, &mut Vec::new())
                    .map_err(|e| format!("{e}: {line}"))?;
            }
            self.lines.insert(line);
        }
        let surface: Vec<usize> = (0..self.impls.len())
            .filter(|&index| self.impl_is_surface(&self.impls[index]))
            .collect();
        for index in surface {
            let implementation = &self.impls[index];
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
            let line = format!(
                "impl{} {} for {}{where_clause}{associated_types}",
                implementation.generics, implementation.trait_text, implementation.owner
            );
            let signature = format!(
                "{} {} {} {} {}",
                implementation.generics,
                implementation.where_clause,
                implementation.trait_text,
                implementation.self_text,
                implementation.members.signatures
            );
            let module = implementation.module.clone();
            self.insert_watched(&module, line, signature);
        }
        self.check_watched()?;
        if self.lines.is_empty() {
            return Err(
                "the crate has no public items at all; refusing an empty inventory".to_owned(),
            );
        }
        Ok(self.lines.into_iter().collect())
    }

    /// Every path in a public signature is resolved; one that reaches a
    /// libsignal crate (`lp::Timestamp` after `use libsignal_protocol as lp;`),
    /// also through a type alias of any visibility, fails, and one that cannot
    /// be resolved fails too.
    fn check_watched(&self) -> Result<(), String> {
        for watched in &self.watched {
            self.check_text(
                &watched.module,
                &watched.signature,
                &HashSet::new(),
                &mut Vec::new(),
            )
            .map_err(|e| format!("{e}\n  in the public line: {}", watched.line))?;
        }
        Ok(())
    }

    /// Checks every path of `text`, written in `module`; `parameters` are
    /// generic parameter names of the enclosing alias, which are not paths.
    /// `aliases` is the chain of type aliases being followed, to refuse cycles.
    fn check_text(
        &self,
        module: &str,
        text: &str,
        parameters: &HashSet<String>,
        aliases: &mut Vec<String>,
    ) -> Result<(), String> {
        for path in paths_in(text) {
            let is_parameter = matches!(path.segments.as_slice(), [only] if !path.leading_colon && parameters.contains(only));
            if is_parameter {
                continue; // a generic parameter of the alias, bound by the caller's path
            }
            let target = self.scopes.resolve(module, &path)?;
            self.check_target(&path, &target, aliases)?;
        }
        Ok(())
    }

    /// Refuses a target in a libsignal crate, and follows a type alias into
    /// its definition.
    fn check_target(
        &self,
        path: &WrittenPath,
        target: &Target,
        aliases: &mut Vec<String>,
    ) -> Result<(), String> {
        match target {
            Target::External(text) if text.contains("libsignal") => Err(format!(
                "names libsignal through `{}` -> {text}",
                path.text()
            )),
            Target::TypeAlias { module, name } => {
                let key = target.text();
                if aliases.contains(&key) {
                    return Err(format!("type alias cycle through {key}"));
                }
                let definition = self
                    .scopes
                    .modules
                    .get(module)
                    .and_then(|scope| scope.type_aliases.get(name))
                    .ok_or_else(|| format!("type alias {key} has no definition"))?;
                aliases.push(key.clone());
                let checked =
                    self.check_text(module, &definition.text, &definition.parameters, aliases);
                aliases.pop();
                checked.map_err(|e| format!("{e} (through the type alias {key})"))
            }
            // A local item other than an alias is checked by its own line;
            // `Self` is named by the impl or trait line; another extern
            // crate is not libsignal.
            Target::Local(_) | Target::SelfType | Target::External(_) => Ok(()),
        }
    }
}
