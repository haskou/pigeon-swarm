// SPDX-License-Identifier: AGPL-3.0-only
//! The set of rustdoc documents one `cargo doc -p <member>` run left in a
//! store, plus the sysroot's `std`, `core` and `alloc`.
//!
//! The store is written by the `RUSTDOC` wrapper of `tools/guards/clippy-sets.sh`:
//! for each documented unit it holds `<crate>-<hash>.json` and a
//! `<crate>-<hash>.unit` file with the unit's crate, version, features and
//! target. A crate built as two units with the same version fails the read
//! (SL-PS771H condition C5): a last-wins store could hide a feature set.
//! Documents load on first use, so `core.json` is read only when a trait that
//! is not on the exclusion list lives there.

use super::error::GenError;
use super::rustdoc::Doc;
use super::scan::{DocFacts, Facts, scan_document};
use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// The sysroot crates the reader knows by name.
pub const SYSROOT_CRATES: &[&str] = &["std", "core", "alloc"];

/// What the wrapper recorded about one documented unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    /// Crate name as rustc spells it.
    pub crate_name: String,
    /// `CARGO_PKG_NAME`: the Cargo package, which differs from the crate name
    /// when the package sets another `[lib] name` (`rustls-webpki` is `webpki`).
    pub package: String,
    /// `CARGO_PKG_VERSION`.
    pub version: String,
    /// The `--cfg feature=...` values, sorted, comma separated; `none` if empty.
    pub features: String,
    /// `--target`, or `host`.
    pub target: String,
    /// The unit's metadata hash (the store key).
    pub hash: String,
    /// The crate root file, as rustdoc was given it: the identity of the package version.
    pub root: String,
    /// The `-C extra-filename` hash of each `--extern` crate, with its root file.
    pub externs: BTreeMap<String, String>,
}

struct Slot {
    path: PathBuf,
    unit: Option<Unit>,
    sysroot: bool,
    doc: Rc<OnceCell<Doc>>,
}

/// A trait impl written in one document for a type of another (N11): the
/// type and the trait as definition paths with the documents that hold them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImplFact {
    /// The document the impl is written in.
    pub source: usize,
    /// The document of the implementing type.
    pub type_home: usize,
    /// Definition path of the implementing type.
    pub type_path: Vec<String>,
    /// The document of the trait, if it was documented.
    pub trait_home: Option<usize>,
    /// Definition path of the trait.
    pub trait_path: Vec<String>,
}

/// The unit records of a store folder, without reading any document.
///
/// # Errors
/// If the folder or a `.unit` record cannot be read.
pub fn units_of(store: &Path) -> Result<Vec<Unit>, GenError> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(store)
        .map_err(|source| GenError::Io {
            path: store.to_owned(),
            source,
        })?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "unit")
        })
        .collect();
    paths.sort();
    paths.iter().map(|path| read_unit(path)).collect()
}

/// A store folder and the units of it a corpus takes.
pub struct Store<'a> {
    /// The folder the wrapper filled.
    pub path: &'a Path,
    /// Which units to take; the first store of a corpus is taken whole.
    pub admit: &'a dyn Fn(&Unit) -> bool,
}

/// The documents of a store.
pub struct Corpus {
    slots: Vec<Slot>,
    keep_functions: bool,
    facts: OnceCell<Facts>,
    sysroot_facts: RefCell<BTreeMap<usize, Rc<DocFacts>>>,
}

thread_local! {
    /// The sysroot documents already opened, by file: one copy of `std.json`
    /// serves the corpus of every triple (each is over a gigabyte in memory).
    static SYSROOT_DOCS: RefCell<BTreeMap<PathBuf, Rc<OnceCell<Doc>>>> = const { RefCell::new(BTreeMap::new()) };
}

fn shared_sysroot_doc(path: PathBuf) -> Rc<OnceCell<Doc>> {
    SYSROOT_DOCS.with(|docs| Rc::clone(docs.borrow_mut().entry(path).or_default()))
}

fn read_unit(path: &Path) -> Result<Unit, GenError> {
    let body = std::fs::read_to_string(path).map_err(|source| GenError::Io {
        path: path.to_owned(),
        source,
    })?;
    let mut values = BTreeMap::new();
    let mut externs = BTreeMap::new();
    for line in body.lines().filter(|line| !line.trim().is_empty()) {
        let (key, value) = line.split_once('=').ok_or_else(|| {
            GenError::malformed(format!("{}: `{line}` is not key=value", path.display()))
        })?;
        if key.trim() == "extern" {
            let (hash, root) = value.split_once('=').ok_or_else(|| {
                GenError::malformed(format!(
                    "{}: `{line}` is not extern=hash=root",
                    path.display()
                ))
            })?;
            externs.insert(hash.to_owned(), root.to_owned());
        } else if values.insert(key.trim(), value.trim().to_owned()).is_some() {
            return Err(GenError::malformed(format!(
                "{}: key `{}` given twice",
                path.display(),
                key.trim()
            )));
        }
    }
    let mut take = |key: &str| {
        values
            .remove(key)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                GenError::malformed(format!("{}: missing or empty `{key}`", path.display()))
            })
    };
    let unit = Unit {
        crate_name: take("crate")?,
        package: take("package")?,
        version: take("version")?,
        features: take("features")?,
        target: take("target")?,
        hash: take("hash")?,
        root: take("root")?,
        externs,
    };
    if let Some(extra) = values.keys().next() {
        return Err(GenError::malformed(format!(
            "{}: unknown key `{extra}`",
            path.display()
        )));
    }
    Ok(unit)
}

impl Corpus {
    /// Opens `store` (the wrapper's output, none for the sysroot-only member) and `sysroot` (a folder holding
    /// `std.json`, `core.json` and `alloc.json`).
    ///
    /// # Errors
    /// If a `.unit` file is malformed, has no `.json` beside it, or two units
    /// share a crate and a version.
    pub fn open(store: Option<&Path>, sysroot: &Path) -> Result<Corpus, GenError> {
        let stores: Vec<Store<'_>> = store
            .map(|path| Store {
                path,
                admit: &|_| true,
            })
            .into_iter()
            .collect();
        Corpus::open_stores(&stores, sysroot)
    }

    /// Opens several stores as one corpus: every unit of the first, and the
    /// units of each later store that its `admit` accepts and no earlier store
    /// holds (the crate and version name a unit once, C5). References between
    /// units resolve by crate root file, so a unit of one store finds its
    /// dependencies in another.
    ///
    /// # Errors
    /// As [`Corpus::open`].
    pub fn open_stores(stores: &[Store<'_>], sysroot: &Path) -> Result<Corpus, GenError> {
        let mut slots = Vec::new();
        let mut seen: BTreeMap<(String, String), String> = BTreeMap::new();
        for (position, store) in stores.iter().enumerate() {
            let mut names: Vec<PathBuf> = std::fs::read_dir(store.path)
                .map_err(|source| GenError::Io {
                    path: store.path.to_owned(),
                    source,
                })?
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| {
                    path.extension()
                        .is_some_and(|extension| extension == "unit")
                })
                .collect();
            names.sort();
            let earlier: BTreeSet<(String, String)> = seen.keys().cloned().collect();
            for unit_path in names {
                let unit = read_unit(&unit_path)?;
                let key = (unit.crate_name.clone(), unit.version.clone());
                if position > 0 && (earlier.contains(&key) || !(store.admit)(&unit)) {
                    continue;
                }
                let json = unit_path.with_extension("json");
                if !json.is_file() {
                    return Err(GenError::malformed(format!(
                        "{} has no rustdoc JSON beside it",
                        unit_path.display()
                    )));
                }
                let description = format!("features [{}] target {}", unit.features, unit.target);
                if let Some(first) = seen.insert(key, description.clone()) {
                    return Err(GenError::malformed(format!(
                        "crate `{}` {} was documented as two units ({first}; {description}): the store cannot say which one a block was read from",
                        unit.crate_name, unit.version
                    )));
                }
                slots.push(Slot {
                    path: json,
                    unit: Some(unit),
                    sysroot: false,
                    doc: Rc::new(OnceCell::new()),
                });
            }
        }
        for name in SYSROOT_CRATES {
            let path_of_sysroot = sysroot.join(format!("{name}.json"));
            slots.push(Slot {
                path: path_of_sysroot.clone(),
                unit: None,
                sysroot: true,
                doc: shared_sysroot_doc(path_of_sysroot),
            });
        }
        Ok(Corpus {
            slots,
            keep_functions: false,
            facts: OnceCell::new(),
            sysroot_facts: RefCell::new(BTreeMap::new()),
        })
    }

    /// Makes [`Corpus::facts`] keep the functions of the documents, which the
    /// selectors `returning` and `taking-bound` read and the others do not
    /// (they would only cost memory).
    pub fn keep_functions(&mut self) {
        self.keep_functions = true;
    }

    /// The indices of the documents of dependency units (not the sysroot).
    pub fn unit_indices(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.slots.len()).filter(|&index| !self.slots[index].sysroot)
    }

    /// The unit record of `index`, `None` for the sysroot.
    #[must_use]
    pub fn unit(&self, index: usize) -> Option<&Unit> {
        self.slots[index].unit.as_ref()
    }

    /// Whether `index` is a sysroot crate (the stability filter applies).
    #[must_use]
    pub fn is_sysroot(&self, index: usize) -> bool {
        self.slots[index].sysroot
    }

    /// The document `index`, read on first use.
    ///
    /// # Errors
    /// If the file does not read.
    pub fn doc(&self, index: usize) -> Result<&Doc, GenError> {
        let slot = &self.slots[index];
        if let Some(doc) = slot.doc.get() {
            return Ok(doc);
        }
        let loaded = Doc::load(&slot.path)?;
        Ok(slot.doc.get_or_init(|| loaded))
    }

    /// The document of `package` at `version`; the sysroot crates are found
    /// by name and `version` is not compared.
    ///
    /// # Errors
    /// If the store holds no such unit.
    pub fn find(&self, package: &str, version: &str) -> Result<usize, GenError> {
        let wanted = package.replace('-', "_");
        self.slots
            .iter()
            .position(|slot| match &slot.unit {
                Some(unit) => unit.crate_name == wanted && unit.version == version,
                None => slot.sysroot && slot.path.file_stem().is_some_and(|stem| *stem == *wanted),
            })
            .ok_or_else(|| {
                GenError::malformed(format!(
                    "package `{package}` {version} was not documented in this member's closure"
                ))
            })
    }

    /// The document that `crate_id` of document `from` refers to: itself for
    /// 0, a sysroot crate by name, a dependency by the unit hash in its rmeta
    /// path. `None` if that crate was not documented.
    ///
    /// # Errors
    /// If `from` fails to load.
    pub fn resolve(&self, from: usize, crate_id: u64) -> Result<Option<usize>, GenError> {
        Ok(self.resolve_from(from, self.doc(from)?, crate_id))
    }

    pub(super) fn resolve_from(&self, from: usize, doc: &Doc, crate_id: u64) -> Option<usize> {
        if crate_id == 0 {
            return Some(from);
        }
        let external = doc.externals.get(&crate_id)?;
        if SYSROOT_CRATES.contains(&external.name.as_str()) {
            return self.find(&external.name, "").ok();
        }
        // A crate that `from` loaded only through a dependency (a blanket impl of a
        // trait two crates away) is not one of its own `--extern`s, but the
        // unit hash names one compiled unit of this run, so any unit that was
        // given it as an extern knows its root file.
        let hash = external.unit_hash.as_ref()?;
        let root = self.slots[from]
            .unit
            .as_ref()
            .and_then(|unit| unit.externs.get(hash))
            .or_else(|| {
                self.slots
                    .iter()
                    .filter_map(|slot| slot.unit.as_ref())
                    .find_map(|unit| unit.externs.get(hash))
            })?;
        self.slots
            .iter()
            .position(|slot| slot.unit.as_ref().is_some_and(|unit| unit.root == *root))
    }

    /// What a pass over every dependency document found (see [`super::scan`]).
    /// Each document is read once and dropped, so memory stays at one document.
    ///
    /// # Errors
    /// If a document fails to load or has a shape the pass does not know.
    pub fn facts(&self) -> Result<&Facts, GenError> {
        if let Some(facts) = self.facts.get() {
            return Ok(facts);
        }
        let mut facts = Facts::default();
        for source in self.unit_indices() {
            let doc = Doc::load(&self.slots[source].path)?;
            let mut found = scan_document(self, source, &doc)?;
            if !self.keep_functions {
                found.functions.clear();
            }
            facts.merge(found);
        }
        Ok(self.facts.get_or_init(|| facts))
    }

    /// The facts of one sysroot document, read once per corpus.
    ///
    /// # Errors
    /// If the document fails to load or has a shape the pass does not know.
    pub fn sysroot_facts(&self, index: usize) -> Result<Rc<DocFacts>, GenError> {
        if let Some(found) = self.sysroot_facts.borrow().get(&index) {
            return Ok(Rc::clone(found));
        }
        let found = Rc::new(scan_document(self, index, self.doc(index)?)?);
        self.sysroot_facts
            .borrow_mut()
            .insert(index, Rc::clone(&found));
        Ok(found)
    }

    /// Every trait impl a dependency document writes for a type of another
    /// document (N11).
    ///
    /// # Errors
    /// As [`Corpus::facts`].
    pub fn impl_facts(&self) -> Result<&[ImplFact], GenError> {
        Ok(&self.facts()?.impls)
    }
}
