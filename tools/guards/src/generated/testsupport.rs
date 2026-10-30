// SPDX-License-Identifier: AGPL-3.0-only
//! Builders of small rustdoc JSON documents (format 61) for the tests, so each
//! shape the reader must handle (private module, glob, rename, foreign impl,
//! stability) is a planted fixture and not a statement about a real crate.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// A document under construction.
pub struct Builder {
    name: String,
    version: String,
    root: u64,
    items: Vec<Value>,
    paths: Vec<(u64, u64, Vec<String>)>,
    externals: Vec<(u64, String, String)>,
    includes_private: bool,
}

fn item(
    id: u64,
    name: Option<&str>,
    visibility: &str,
    kind: &str,
    body: Value,
    stability: Value,
) -> Value {
    let mut entry = json!({
        "id": id, "crate_id": 0, "name": name, "span": null, "visibility": visibility,
        "docs": "", "links": {}, "attrs": [], "deprecation": null,
        "const_stability": null
    });
    entry["stability"] = stability;
    entry["inner"] = Value::Object(std::iter::once((kind.to_owned(), body)).collect());
    entry
}

/// A stable record since `version`.
#[must_use]
pub fn stable(version: &str) -> Value {
    json!({ "feature": "f", "level": { "stable": { "since": version } } })
}

/// An unstable record.
#[must_use]
pub fn unstable() -> Value {
    json!({ "feature": "f", "level": "unstable" })
}

impl Builder {
    /// A crate called `name` whose root module has id 0.
    #[must_use]
    pub fn new(name: &str, version: &str) -> Builder {
        Builder {
            name: name.to_owned(),
            version: version.to_owned(),
            root: 0,
            items: Vec::new(),
            paths: Vec::new(),
            externals: Vec::new(),
            includes_private: true,
        }
    }

    /// Makes the document claim it was built without `--document-private-items`.
    #[must_use]
    pub fn without_private(mut self) -> Builder {
        self.includes_private = false;
        self
    }

    /// The root module with the given children.
    #[must_use]
    pub fn root(mut self, children: &[u64]) -> Builder {
        let name = self.name.clone();
        self.items.push(item(
            0,
            Some(&name),
            "public",
            "module",
            json!({"is_crate": true, "items": children, "is_stripped": false}),
            Value::Null,
        ));
        self
    }

    /// A module.
    #[must_use]
    pub fn module(mut self, id: u64, name: &str, public: bool, children: &[u64]) -> Builder {
        let visibility = if public { "public" } else { "crate" };
        self.items.push(item(
            id,
            Some(name),
            visibility,
            "module",
            json!({"is_crate": false, "items": children, "is_stripped": false}),
            Value::Null,
        ));
        self
    }

    /// A struct with the given impl ids; `definition` is its definition path
    /// below the crate name.
    #[must_use]
    pub fn strukt(mut self, id: u64, name: &str, definition: &[&str], impls: &[u64]) -> Builder {
        self.items.push(item(id, Some(name), "public", "struct", json!({"kind": "unit", "generics": {"params": [], "where_predicates": []}, "impls": impls}), Value::Null));
        self.define(id, 0, definition)
    }

    /// A trait with the given method ids.
    #[must_use]
    pub fn trait_(mut self, id: u64, name: &str, definition: &[&str], methods: &[u64]) -> Builder {
        self.items.push(item(id, Some(name), "public", "trait", json!({"is_auto": false, "is_unsafe": false, "is_dyn_compatible": true, "items": methods, "generics": {"params": [], "where_predicates": []}, "bounds": [], "implementations": []}), Value::Null));
        self.define(id, 0, definition)
    }

    /// A function (a free function, a method or a trait item), with a
    /// stability record or `Value::Null`.
    #[must_use]
    pub fn function(mut self, id: u64, name: &str, visibility: &str, stability: Value) -> Builder {
        self.items.push(item(id, Some(name), visibility, "function", json!({"sig": {"inputs": [], "output": null, "is_c_variadic": false}, "generics": {"params": [], "where_predicates": []}, "header": {}, "has_body": true}), stability));
        self
    }

    /// Any item, with its body written out (a function with a signature, an
    /// impl with generics, an alias, an associated type).
    #[must_use]
    pub fn raw_item(
        mut self,
        id: u64,
        name: Option<&str>,
        visibility: &str,
        kind: &str,
        body: Value,
    ) -> Builder {
        self.items
            .push(item(id, name, visibility, kind, body, Value::Null));
        self
    }

    /// An impl block. `trait_id` names a trait through `paths`; `for_id` the type.
    #[must_use]
    pub fn impl_block(
        mut self,
        id: u64,
        trait_id: Option<u64>,
        for_id: u64,
        methods: &[u64],
    ) -> Builder {
        let trait_ref = trait_id.map_or(
            Value::Null,
            |trait_id| json!({"path": "T", "id": trait_id, "args": null}),
        );
        self.items.push(item(id, None, "default", "impl", json!({"is_unsafe": false, "generics": {"params": [], "where_predicates": []}, "provided_trait_methods": [], "trait": trait_ref, "for": {"resolved_path": {"path": "X", "id": for_id, "args": null}}, "items": methods, "is_negative": false, "is_synthetic": false, "blanket_impl": null}), Value::Null));
        self
    }

    /// A `use` item.
    #[must_use]
    pub fn use_item(
        mut self,
        id: u64,
        source: &str,
        name: &str,
        target: Option<u64>,
        glob: bool,
    ) -> Builder {
        self.items.push(item(
            id,
            None,
            "public",
            "use",
            json!({"source": source, "name": name, "id": target, "is_glob": glob}),
            Value::Null,
        ));
        self
    }

    /// A path entry: `crate_id` 0 for this crate.
    #[must_use]
    pub fn define(mut self, id: u64, crate_id: u64, definition: &[&str]) -> Builder {
        let mut path = vec![self.name.clone()];
        if crate_id != 0 {
            path.clear();
        }
        path.extend(definition.iter().map(|segment| (*segment).to_owned()));
        self.paths.push((id, crate_id, path));
        self
    }

    /// Adds `#[doc(cfg(predicate))]` to the item `id`.
    #[must_use]
    pub fn doc_cfg(mut self, id: u64, predicate: &str) -> Builder {
        let text = format!("#[doc(cfg({predicate}))]");
        for entry in &mut self.items {
            if entry["id"] == id
                && let Some(attrs) = entry["attrs"].as_array_mut()
            {
                attrs.push(json!({ "other": text }));
            }
        }
        self
    }

    /// A path entry for an item of another crate, written in full.
    #[must_use]
    pub fn foreign(mut self, id: u64, crate_id: u64, path: &[&str]) -> Builder {
        self.paths.push((
            id,
            crate_id,
            path.iter().map(|segment| (*segment).to_owned()).collect(),
        ));
        self
    }

    /// An external crate; `rmeta_hash` is the hash in its rmeta file name.
    #[must_use]
    pub fn external(mut self, crate_id: u64, name: &str, rmeta_hash: &str) -> Builder {
        self.externals.push((
            crate_id,
            name.to_owned(),
            format!("/t/lib{name}-{rmeta_hash}.rmeta"),
        ));
        self
    }

    /// The JSON document.
    #[must_use]
    pub fn json(&self) -> Value {
        let index: serde_json::Map<String, Value> = self
            .items
            .iter()
            .map(|entry| (entry["id"].to_string(), entry.clone()))
            .collect();
        let paths: serde_json::Map<String, Value> = self
            .paths
            .iter()
            .map(|(id, crate_id, path)| {
                (
                    id.to_string(),
                    json!({"crate_id": crate_id, "path": path, "kind": "struct"}),
                )
            })
            .collect();
        let externals: serde_json::Map<String, Value> = self
            .externals
            .iter()
            .map(|(id, name, path)| {
                (
                    id.to_string(),
                    json!({"name": name, "html_root_url": null, "path": path}),
                )
            })
            .collect();
        json!({
            "root": self.root, "crate_version": self.version, "includes_private": self.includes_private,
            "index": index, "paths": paths, "external_crates": externals,
            "target": {"triple": "x", "target_features": []}, "format_version": 61
        })
    }

    /// Writes `<dir>/<name>-<hash>.json` and its `.unit` file; `externs`
    /// maps an rmeta hash to the root file of that dependency.
    pub fn store(
        &self,
        dir: &Path,
        hash: &str,
        root: &str,
        features: &str,
        externs: &[(&str, &str)],
    ) -> PathBuf {
        std::fs::create_dir_all(dir).expect("create the store");
        let stem = dir.join(format!("{}-{hash}", self.name));
        std::fs::write(stem.with_extension("json"), self.json().to_string()).expect("write json");
        let mut unit = format!(
            "crate={}\npackage={}\nversion={}\nfeatures={features}\ntarget=host\nhash={hash}\nroot={root}\n",
            self.name, self.name, self.version
        );
        for (rmeta_hash, dependency_root) in externs {
            unit.push_str(&["extern=", rmeta_hash, "=", dependency_root, "\n"].concat());
        }
        std::fs::write(stem.with_extension("unit"), unit).expect("write unit");
        stem
    }
}

/// A scratch folder removed on drop.
pub struct Scratch(pub PathBuf);

impl Scratch {
    /// A new empty folder named after the test.
    #[must_use]
    pub fn new(name: &str) -> Scratch {
        let path = std::env::temp_dir().join(format!("td-ps771-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create scratch");
        Scratch(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
