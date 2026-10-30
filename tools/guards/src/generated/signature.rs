// SPDX-License-Identifier: AGPL-3.0-only
//! What a function signature names, read from the types of a rustdoc JSON
//! document (PS-793, selectors `returning` and `taking-bound`).
//!
//! The walk is exhaustive over the `Type` variants of format 61 and over the
//! shapes of generic arguments and bounds: a variant it does not know stops
//! the run instead of being skipped, so a layout change after a nightly bump
//! cannot make a signature look shorter than it is.
//!
//! "Names" means anywhere in the type: `Option<Instant>`, `&[Instant]`,
//! `impl Future<Output = Instant>`, `Box<dyn Fn() -> Instant>`,
//! `fn() -> Instant`, `<Self as Tr>::Out` and the arguments of every path.

use super::error::GenError;
use serde_json::Value;
use std::collections::BTreeMap;

/// What one type expression names.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Named {
    /// Item ids of every path in the type: a struct, enum, union, alias or trait.
    pub items: Vec<u64>,
    /// Names of the generic parameters the type mentions (`R` of `&mut R`,
    /// `Self` too).
    pub generics: Vec<String>,
    /// Trait ids of every `impl Trait` and `dyn Trait` bound in the type.
    pub bounds: Vec<u64>,
    /// Associated types of `Self` (`Self::Output` gives `Output`).
    pub projections: Vec<String>,
}

fn malformed(what: &str, detail: &str) -> GenError {
    GenError::malformed(format!("signature: {what}: {detail}"))
}

fn single(value: &Value, what: &str) -> Result<(String, Value), GenError> {
    match value {
        Value::String(kind) => Ok((kind.clone(), Value::Null)),
        Value::Object(object) if object.len() == 1 => object
            .iter()
            .next()
            .map(|(key, body)| (key.clone(), body.clone()))
            .ok_or_else(|| malformed(what, "empty object")),
        _ => Err(malformed(what, "neither a name nor an object with one key")),
    }
}

fn path_id(path: &Value, what: &str) -> Result<u64, GenError> {
    path.get("id")
        .and_then(Value::as_u64)
        .ok_or_else(|| malformed(what, "a path without an id"))
}

impl Named {
    /// Adds everything `ty` names.
    ///
    /// # Errors
    /// On a type or argument shape the reader does not know.
    pub fn add_type(&mut self, ty: &Value) -> Result<(), GenError> {
        let (kind, body) = single(ty, "type")?;
        match kind.as_str() {
            "resolved_path" => {
                self.items.push(path_id(&body, "resolved_path")?);
                self.add_arguments(body.get("args"))
            }
            "dyn_trait" => {
                for poly in array(&body, "traits", "dyn_trait")? {
                    let path = poly
                        .get("trait")
                        .ok_or_else(|| malformed("dyn_trait", "a bound without a trait"))?;
                    self.bounds.push(path_id(path, "dyn_trait")?);
                    self.add_arguments(path.get("args"))?;
                }
                Ok(())
            }
            "generic" => {
                self.generics.push(
                    body.as_str()
                        .ok_or_else(|| malformed("generic", "the name is not text"))?
                        .to_owned(),
                );
                Ok(())
            }
            "primitive" | "infer" => Ok(()),
            "function_pointer" => {
                let sig = body
                    .get("sig")
                    .ok_or_else(|| malformed("function_pointer", "no sig"))?;
                for input in array(sig, "inputs", "function_pointer")? {
                    let ty = input
                        .get(1)
                        .ok_or_else(|| malformed("function_pointer", "an input without a type"))?;
                    self.add_type(ty)?;
                }
                self.add_optional(sig.get("output"))
            }
            "tuple" => {
                for element in body
                    .as_array()
                    .ok_or_else(|| malformed("tuple", "not an array"))?
                {
                    self.add_type(element)?;
                }
                Ok(())
            }
            "slice" => self.add_type(&body),
            "array" | "pat" | "raw_pointer" | "borrowed_ref" => self.add_type(
                body.get("type")
                    .ok_or_else(|| malformed(&kind, "no type"))?,
            ),
            "impl_trait" => {
                for bound in body
                    .as_array()
                    .ok_or_else(|| malformed("impl_trait", "not an array"))?
                {
                    self.add_bound(bound, true)?;
                }
                Ok(())
            }
            "qualified_path" => self.add_qualified(&body),
            other => Err(malformed("type", &format!("unknown variant `{other}`"))),
        }
    }

    fn add_optional(&mut self, ty: Option<&Value>) -> Result<(), GenError> {
        match ty {
            Some(ty) if !ty.is_null() => self.add_type(ty),
            _ => Ok(()),
        }
    }

    fn add_qualified(&mut self, body: &Value) -> Result<(), GenError> {
        let self_type = body
            .get("self_type")
            .ok_or_else(|| malformed("qualified_path", "no self_type"))?;
        if self_type.get("generic").and_then(Value::as_str) == Some("Self")
            && let Some(name) = body.get("name").and_then(Value::as_str)
        {
            self.projections.push(name.to_owned());
        }
        self.add_type(self_type)?;
        if let Some(path) = body.get("trait").filter(|path| !path.is_null()) {
            self.items.push(path_id(path, "qualified_path")?);
            self.add_arguments(path.get("args"))?;
        }
        self.add_arguments(body.get("args"))
    }

    /// A bound of an `impl Trait` or `dyn Trait`; `record` adds the trait to
    /// [`Named::bounds`].
    fn add_bound(&mut self, bound: &Value, record: bool) -> Result<(), GenError> {
        let (kind, body) = single(bound, "bound")?;
        match kind.as_str() {
            "trait_bound" => {
                let path = body
                    .get("trait")
                    .ok_or_else(|| malformed("trait_bound", "no trait"))?;
                if record {
                    self.bounds.push(path_id(path, "trait_bound")?);
                }
                self.add_arguments(path.get("args"))
            }
            "outlives" | "use" => Ok(()),
            other => Err(malformed("bound", &format!("unknown variant `{other}`"))),
        }
    }

    fn add_arguments(&mut self, args: Option<&Value>) -> Result<(), GenError> {
        let Some(args) = args.filter(|args| !args.is_null()) else {
            return Ok(());
        };
        let (kind, body) = single(args, "generic arguments")?;
        match kind.as_str() {
            "angle_bracketed" => {
                for argument in array(&body, "args", "angle_bracketed")? {
                    let (argument_kind, inner) = single(argument, "generic argument")?;
                    match argument_kind.as_str() {
                        "type" => self.add_type(&inner)?,
                        "lifetime" | "const" | "infer" => {}
                        other => {
                            return Err(malformed(
                                "generic argument",
                                &format!("unknown variant `{other}`"),
                            ));
                        }
                    }
                }
                for constraint in array(&body, "constraints", "angle_bracketed")? {
                    self.add_constraint(constraint)?;
                }
                Ok(())
            }
            "parenthesized" => {
                for input in array(&body, "inputs", "parenthesized")? {
                    self.add_type(input)?;
                }
                self.add_optional(body.get("output"))
            }
            "return_type_notation" => Ok(()),
            other => Err(malformed(
                "generic arguments",
                &format!("unknown variant `{other}`"),
            )),
        }
    }

    fn add_constraint(&mut self, constraint: &Value) -> Result<(), GenError> {
        self.add_arguments(constraint.get("args"))?;
        let binding = constraint
            .get("binding")
            .ok_or_else(|| malformed("constraint", "no binding"))?;
        let (kind, body) = single(binding, "constraint binding")?;
        match kind.as_str() {
            "equality" => {
                let (term, inner) = single(&body, "constraint term")?;
                match term.as_str() {
                    "type" => self.add_type(&inner),
                    "constant" => Ok(()),
                    other => Err(malformed(
                        "constraint term",
                        &format!("unknown variant `{other}`"),
                    )),
                }
            }
            "constraint" => {
                for bound in body
                    .as_array()
                    .ok_or_else(|| malformed("constraint", "not an array"))?
                {
                    self.add_bound(bound, true)?;
                }
                Ok(())
            }
            other => Err(malformed(
                "constraint binding",
                &format!("unknown variant `{other}`"),
            )),
        }
    }
}

fn array<'a>(value: &'a Value, key: &str, what: &str) -> Result<&'a Vec<Value>, GenError> {
    value
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| malformed(what, &format!("`{key}` is not an array")))
}

/// The trait ids of the plain (not `?Sized`) bounds in `bounds`.
fn trait_ids(bounds: &Value, what: &str) -> Result<Vec<u64>, GenError> {
    let mut found = Vec::new();
    for bound in bounds
        .as_array()
        .ok_or_else(|| malformed(what, "bounds are not an array"))?
    {
        let (kind, body) = single(bound, "bound")?;
        match kind.as_str() {
            "trait_bound" => {
                let modifier = body
                    .get("modifier")
                    .and_then(Value::as_str)
                    .unwrap_or("none");
                if modifier == "none" {
                    found.push(path_id(
                        body.get("trait")
                            .ok_or_else(|| malformed(what, "a bound without a trait"))?,
                        what,
                    )?);
                }
            }
            "outlives" | "use" => {}
            other => return Err(malformed(what, &format!("unknown bound `{other}`"))),
        }
    }
    Ok(found)
}

/// The traits that bound each generic parameter of a `generics` record, by
/// parameter name: the bounds written on the parameter and the `where`
/// predicates whose subject is the parameter itself (`Self` too).
///
/// # Errors
/// On a record shape the reader does not know.
pub fn bounds_of(generics: &Value) -> Result<BTreeMap<String, Vec<u64>>, GenError> {
    let mut found: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for parameter in array(generics, "params", "generics")? {
        let name = parameter
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("generics", "a parameter without a name"))?;
        let kind = parameter
            .get("kind")
            .ok_or_else(|| malformed("generics", "a parameter without a kind"))?;
        if let Some(body) = kind.get("type") {
            let bounds = body
                .get("bounds")
                .ok_or_else(|| malformed("generics", "a type parameter without bounds"))?;
            found
                .entry(name.to_owned())
                .or_default()
                .extend(trait_ids(bounds, "generics")?);
        }
    }
    for predicate in array(generics, "where_predicates", "generics")? {
        let (kind, body) = single(predicate, "where predicate")?;
        match kind.as_str() {
            "bound_predicate" => {
                let subject = body
                    .get("type")
                    .and_then(|ty| ty.get("generic"))
                    .and_then(Value::as_str);
                if let Some(name) = subject {
                    let bounds = body
                        .get("bounds")
                        .ok_or_else(|| malformed("where predicate", "no bounds"))?;
                    found
                        .entry(name.to_owned())
                        .or_default()
                        .extend(trait_ids(bounds, "where predicate")?);
                }
            }
            "lifetime_predicate" | "eq_predicate" => {}
            other => {
                return Err(malformed(
                    "where predicate",
                    &format!("unknown variant `{other}`"),
                ));
            }
        }
    }
    Ok(found)
}

/// The trait ids of the supertraits of a trait item: its own bounds and the
/// `where Self: Tr` predicates.
///
/// # Errors
/// On a record shape the reader does not know.
pub fn supertraits_of(trait_body: &Value) -> Result<Vec<u64>, GenError> {
    let mut found = match trait_body.get("bounds") {
        Some(bounds) => trait_ids(bounds, "trait bounds")?,
        None => Vec::new(),
    };
    if let Some(generics) = trait_body.get("generics") {
        found.extend(bounds_of(generics)?.remove("Self").unwrap_or_default());
    }
    Ok(found)
}

#[cfg(test)]
mod tests;
