// SPDX-License-Identifier: AGPL-3.0-only
//! One rustdoc JSON document (format 61, `--document-private-items
//! --document-hidden-items`) read strictly: every field the generator uses
//! must be present with the right type, so a layout change after a nightly
//! bump stops the run instead of producing a shorter list (spike G1 part 2,
//! N15).
//!
//! Names in the JSON are definition paths (`digest::digest::Digest`), and a
//! private module does not resolve in clippy, so [`Doc::names`] rebuilds the
//! public paths from module, `use` and glob items (N10, N19).

use super::cfgs;
use super::error::GenError;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;

/// The only `format_version` the reader understands.
pub const FORMAT_VERSION: u64 = 61;

/// What an item's `stability` record says (sysroot crates only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stability {
    /// `#[stable(since = ...)]`.
    Stable(String),
    /// `#[unstable]`: not callable on a stable compiler.
    Unstable,
}

/// One item of the index; the documentation text is dropped on read.
#[derive(Debug, Clone)]
pub struct Item {
    /// The item name, `None` for impls and `use` items.
    pub name: Option<String>,
    /// The key of `inner`: `function`, `struct`, `trait`, `impl`, `use`, ...
    pub kind: String,
    /// `visibility == "public"`.
    pub public: bool,
    /// The kind-specific body.
    pub inner: Value,
    /// The stability record, if the item has one.
    pub stability: Option<Stability>,
    /// The predicates of the `#[doc(cfg(...))]` attributes: the conditions the
    /// item exists under (sysroot platform modules, C3).
    pub cfgs: Vec<String>,
}

/// A path entry: the definition path of an item, local or external.
#[derive(Debug, Clone)]
pub struct PathInfo {
    /// 0 for this crate.
    pub crate_id: u64,
    /// Definition path, crate name first.
    pub path: Vec<String>,
}

/// An external crate this document refers to.
#[derive(Debug, Clone)]
pub struct External {
    /// Crate name.
    pub name: String,
    /// The `-C extra-filename` hash of its rmeta file (names the unit that
    /// built it), if the path has one.
    pub unit_hash: Option<String>,
}

/// Public names of the items of one document.
#[derive(Debug, Default)]
pub struct Names {
    /// Every public path an item has.
    pub by_path: HashMap<Vec<String>, u64>,
    /// The shortest public path of each item.
    pub shortest: HashMap<u64, Vec<String>>,
}

/// A parsed document.
#[derive(Debug)]
pub struct Doc {
    /// The crate name (the root module's name).
    pub crate_name: String,
    /// `crate_version`.
    pub version: String,
    /// The root module id.
    pub root: u64,
    /// The index, by id.
    pub items: HashMap<u64, Item>,
    /// `paths`, by id.
    pub paths: HashMap<u64, PathInfo>,
    /// `external_crates`, by crate id.
    pub externals: HashMap<u64, External>,
    /// Definition path -> id of the items of this crate.
    pub by_definition: HashMap<Vec<String>, u64>,
    pub(super) names: Names,
    /// Globs that name a module outside this crate: public paths of items
    /// that only they re-export are unknown.
    pub external_globs: Vec<String>,
}

fn field<'a>(value: &'a Value, key: &str, what: &str) -> Result<&'a Value, GenError> {
    value
        .get(key)
        .ok_or_else(|| GenError::malformed(format!("{what}: missing `{key}`")))
}

fn text<'a>(value: &'a Value, key: &str, what: &str) -> Result<&'a str, GenError> {
    field(value, key, what)?
        .as_str()
        .ok_or_else(|| GenError::malformed(format!("{what}: `{key}` is not a string")))
}

fn number(value: &Value, key: &str, what: &str) -> Result<u64, GenError> {
    field(value, key, what)?
        .as_u64()
        .ok_or_else(|| GenError::malformed(format!("{what}: `{key}` is not an unsigned number")))
}

/// The ids in the array `key` of `value`.
///
/// # Errors
/// If the key is missing, is not an array, or holds something that is not an id.
pub fn ids(value: &Value, key: &str, what: &str) -> Result<Vec<u64>, GenError> {
    field(value, key, what)?
        .as_array()
        .ok_or_else(|| GenError::malformed(format!("{what}: `{key}` is not an array")))?
        .iter()
        .map(|entry| {
            entry
                .as_u64()
                .ok_or_else(|| GenError::malformed(format!("{what}: `{key}` holds a non-id")))
        })
        .collect()
}

fn stability(item: &Value, what: &str) -> Result<Option<Stability>, GenError> {
    let Some(record) = item.get("stability").filter(|record| !record.is_null()) else {
        return Ok(None);
    };
    let level = field(record, "level", what)?;
    if let Some(stable) = level.get("stable") {
        return Ok(Some(Stability::Stable(
            text(stable, "since", what)?.to_owned(),
        )));
    }
    if level.as_str() == Some("unstable") || level.get("unstable").is_some() {
        return Ok(Some(Stability::Unstable));
    }
    Err(GenError::malformed(format!(
        "{what}: stability level is neither stable nor unstable"
    )))
}

/// The conditions an item exists under, as predicate texts: the argument of
/// every `#[doc(cfg(...))]` and the conjuncts of every `#[cfg(...)]` the
/// compiler traced into the attributes.
fn doc_cfgs(item: &Value, what: &str) -> Result<Vec<String>, GenError> {
    let attrs = item
        .get("attrs")
        .and_then(Value::as_array)
        .ok_or_else(|| GenError::malformed(format!("{what}: `attrs` is not an array")))?;
    let mut found = Vec::new();
    for text in attrs
        .iter()
        .filter_map(|attr| attr.get("other").and_then(Value::as_str))
    {
        if let Some(predicate) = text
            .strip_prefix("#[doc(cfg(")
            .and_then(|rest| rest.strip_suffix("))]"))
        {
            found.push(predicate.to_owned());
        } else if text.starts_with("#[attr = CfgTrace(") {
            found.extend(
                cfgs::trace::conjuncts(text)
                    .map_err(|problem| GenError::malformed(format!("{what}: {problem}")))?,
            );
        }
    }
    Ok(found)
}

fn parse_item(id: &str, entry: &mut Value) -> Result<(u64, Item), GenError> {
    let what = format!("item {id}");
    let id_number = number(entry, "id", &what)?;
    let inner = entry
        .get_mut("inner")
        .map(Value::take)
        .ok_or_else(|| GenError::malformed(format!("{what}: missing `inner`")))?;
    // A variant with no data is a bare string (`"inner": "primitive"` style).
    let (kind, body) = match inner {
        Value::String(kind) => (kind, Value::Null),
        Value::Object(object) if object.len() == 1 => object.into_iter().next().unwrap_or_default(),
        _ => {
            return Err(GenError::malformed(format!(
                "{what}: `inner` is neither a name nor an object with one key"
            )));
        }
    };
    let name = match entry.get("name") {
        Some(Value::String(name)) => Some(name.clone()),
        Some(Value::Null) | None => None,
        Some(_) => {
            return Err(GenError::malformed(format!(
                "{what}: `name` is not a string"
            )));
        }
    };
    let public = text(entry, "visibility", &what).is_ok_and(|visibility| visibility == "public");
    Ok((
        id_number,
        Item {
            name,
            kind,
            public,
            inner: body,
            stability: stability(entry, &what)?,
            cfgs: doc_cfgs(entry, &what)?,
        },
    ))
}

fn parse_external(id: &str, entry: &Value) -> Result<(u64, External), GenError> {
    let what = format!("external crate {id}");
    let crate_id = id
        .parse()
        .map_err(|_| GenError::malformed(format!("{what}: id is not a number")))?;
    let unit_hash = entry
        .get("path")
        .and_then(Value::as_str)
        .and_then(|path| Path::new(path).file_stem()?.to_str())
        .and_then(|stem| stem.rsplit_once('-').map(|(_, hash)| hash.to_owned()));
    Ok((
        crate_id,
        External {
            name: text(entry, "name", &what)?.to_owned(),
            unit_hash,
        },
    ))
}

/// Parses `bytes` without the default depth limit of `serde_json` of 128: the type
/// trees of generic-array and `typenum` crates nest deeper, and a document that
/// cannot be read would silently drop its crate. The caller runs on a thread
/// with a large stack (see `main.rs`).
pub(super) fn parse_unbounded(bytes: &[u8]) -> Result<Value, serde_json::Error> {
    let mut reader = serde_json::Deserializer::from_slice(bytes);
    reader.disable_recursion_limit();
    let mut stream = reader.into_iter::<Value>();
    match stream.next() {
        Some(parsed) => parsed,
        // An empty file: let serde_json say what it says for empty input.
        None => serde_json::from_slice(bytes),
    }
}

impl Doc {
    /// Reads the document at `path`.
    ///
    /// # Errors
    /// If the file is unreadable, is not JSON, has another `format_version`,
    /// lacks `includes_private`, or any field the reader needs is wrong.
    pub fn load(path: &Path) -> Result<Doc, GenError> {
        let bytes = std::fs::read(path).map_err(|source| GenError::Io {
            path: path.to_owned(),
            source,
        })?;
        let json = parse_unbounded(&bytes).map_err(|source| GenError::Json {
            path: path.to_owned(),
            source,
        })?;
        drop(bytes);
        Doc::from_json(json)
            .map_err(|error| GenError::malformed(format!("{}: {error}", path.display())))
    }

    /// Reads a parsed document.
    ///
    /// # Errors
    /// As [`Doc::load`].
    pub fn from_json(mut json: Value) -> Result<Doc, GenError> {
        if number(&json, "format_version", "document")? != FORMAT_VERSION {
            return Err(GenError::malformed(format!(
                "format_version is not {FORMAT_VERSION}: the reader is tied to the pinned nightly"
            )));
        }
        if field(&json, "includes_private", "document")?.as_bool() != Some(true) {
            return Err(GenError::malformed(
                "includes_private is not true: rerun rustdoc with --document-private-items"
                    .to_owned(),
            ));
        }
        let root = number(&json, "root", "document")?;
        let mut items = HashMap::new();
        let index = json
            .get_mut("index")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| GenError::malformed("document: `index` is not an object"))?;
        for (id, entry) in index.iter_mut() {
            let (number, item) = parse_item(id, entry)?;
            items.insert(number, item);
        }
        let mut paths = HashMap::new();
        for (id, entry) in field(&json, "paths", "document")?
            .as_object()
            .ok_or_else(|| GenError::malformed("document: `paths` is not an object"))?
        {
            let what = format!("path {id}");
            let segments = field(entry, "path", &what)?
                .as_array()
                .ok_or_else(|| GenError::malformed(format!("{what}: `path` is not an array")))?
                .iter()
                .map(|segment| segment.as_str().map(str::to_owned))
                .collect::<Option<Vec<String>>>()
                .ok_or_else(|| GenError::malformed(format!("{what}: a segment is not text")))?;
            let id_number = id
                .parse()
                .map_err(|_| GenError::malformed(format!("{what}: id is not a number")))?;
            paths.insert(
                id_number,
                PathInfo {
                    crate_id: number(entry, "crate_id", &what)?,
                    path: segments,
                },
            );
        }
        let mut externals = HashMap::new();
        for (id, entry) in field(&json, "external_crates", "document")?
            .as_object()
            .ok_or_else(|| GenError::malformed("document: `external_crates` is not an object"))?
        {
            let (crate_id, external) = parse_external(id, entry)?;
            externals.insert(crate_id, external);
        }
        let root_item = items
            .get(&root)
            .ok_or_else(|| GenError::malformed("document: the root item is not in the index"))?;
        let crate_name = root_item
            .name
            .clone()
            .ok_or_else(|| GenError::malformed("document: the root module has no name"))?;
        let by_definition = paths
            .iter()
            .filter(|(_, info)| info.crate_id == 0)
            .map(|(id, info)| (info.path.clone(), *id))
            .collect();
        let version = json
            .get("crate_version")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let mut doc = Doc {
            crate_name,
            version,
            root,
            items,
            paths,
            externals,
            by_definition,
            names: Names::default(),
            external_globs: Vec::new(),
        };
        doc.build_names()?;
        Ok(doc)
    }

    /// The item with `id`, if this crate has it.
    #[must_use]
    pub fn item(&self, id: u64) -> Option<&Item> {
        self.items.get(&id)
    }

    /// The public paths of this crate's items.
    #[must_use]
    pub fn names(&self) -> &Names {
        &self.names
    }
}
