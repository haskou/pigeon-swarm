// SPDX-License-Identifier: AGPL-3.0-only
//! What the inputs stamp is computed from: the generator files and their
//! sha-256, the lock digest, and the resolved features of `cargo metadata`.

use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

/// `<count> sha256:<hex>` of the lines.
///
/// # Errors
/// If `sha256sum` cannot run.
pub fn locked_digest(crates_read: &[String]) -> Result<String, String> {
    let digest = sha256(crates_read.join("\n").as_bytes())?;
    Ok(format!("{} {digest}", crates_read.len()))
}

/// The folders and files whose text is the generator.
const TOOL_ROOTS: [&str; 4] = [
    "tools/guards/src/generated.rs",
    "tools/guards/src/generated",
    "tools/guards/clippy-sets-rustdoc.sh",
    "tools/guards/clippy-sets.sh",
];

/// A file whose edits do not change what a regeneration writes: the files
/// and the `tests` folders that only tests use, and the reviewed inventory, which the stable rule
/// reads and the regeneration never does (its edits are reviewed rows).
fn is_test_file(name: &str) -> bool {
    name == "tests.rs" || name == "tests" || name == "testsupport.rs" || name == "inventory.rs"
}

fn collect(root: &Path, relative: &str, out: &mut Vec<(String, Vec<u8>)>) -> Result<(), String> {
    let path = root.join(relative);
    let read =
        |path: &Path| std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()));
    if path.is_dir() {
        let mut names: Vec<_> = std::fs::read_dir(&path)
            .map_err(|error| format!("{}: {error}", path.display()))?
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for name in names.into_iter().filter(|name| !is_test_file(name)) {
            collect(root, &format!("{relative}/{name}"), out)?;
        }
    } else if path.is_file() {
        out.push((relative.to_owned(), read(&path)?));
    } else {
        return Err(format!("{}: missing", path.display()));
    }
    Ok(())
}

/// The files of the generator under `root`: `src/generated.rs`, every file
/// under `src/generated/` except the test files, the RUSTDOC wrapper and the
/// script. A new generator file is covered without a list to edit.
///
/// # Errors
/// If one of them cannot be read.
pub fn tool_files(root: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut files = Vec::new();
    for relative in TOOL_ROOTS {
        collect(root, relative, &mut files)?;
    }
    Ok(files)
}

/// `sha256:<hex>` of the named files (names and lengths are part of the hash).
///
/// # Errors
/// If `sha256sum` cannot run.
pub fn tool_sha(files: &[(String, Vec<u8>)]) -> Result<String, String> {
    let mut data = Vec::new();
    for (name, content) in files {
        data.extend_from_slice(format!("{name}\0{}\0", content.len()).as_bytes());
        data.extend_from_slice(content);
    }
    sha256(&data)
}

/// `sha256:<hex>` of `data`, through the system `sha256sum` (the guards crate
/// depends on no cryptographic library).
fn sha256(data: &[u8]) -> Result<String, String> {
    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| format!("cannot run sha256sum: {error}"))?;
    child
        .stdin
        .take()
        .ok_or("sha256sum has no stdin")?
        .write_all(data)
        .map_err(|error| format!("sha256sum: {error}"))?;
    let output = child
        .wait_with_output()
        .map_err(|error| format!("sha256sum: {error}"))?;
    let text = String::from_utf8_lossy(&output.stdout);
    let hex = text.split_whitespace().next().unwrap_or_default();
    if !output.status.success() || hex.len() != 64 {
        return Err("sha256sum did not return a digest".to_owned());
    }
    Ok(format!("sha256:{hex}"))
}

/// The output of `cargo metadata --format-version 1 --locked --offline` for the
/// workspace at `root` (the resolved graph, with the features of each node).
///
/// # Errors
/// If cargo cannot run or fails.
pub fn resolved_metadata(root: &Path) -> Result<String, String> {
    metadata_command(root, None)
}

/// [`resolved_metadata`] for the packages a build for `triple` resolves
/// (`--filter-platform`).
///
/// # Errors
/// If cargo cannot run or fails.
pub fn resolved_metadata_for(root: &Path, triple: &str) -> Result<String, String> {
    metadata_command(root, Some(triple))
}

fn metadata_command(root: &Path, triple: Option<&str>) -> Result<String, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command.args(["metadata", "--format-version", "1", "--locked", "--offline"]);
    if let Some(triple) = triple {
        command.args(["--filter-platform", triple]);
    }
    let output = command
        .arg("--manifest-path")
        .arg(root.join("Cargo.toml"))
        .output()
        .map_err(|error| format!("cannot run cargo metadata: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata --locked --offline failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    String::from_utf8(output.stdout).map_err(|error| format!("cargo metadata: {error}"))
}

fn source_name(source: Option<&str>) -> &str {
    match source {
        None => "path",
        Some(source) if source == crate::rules::CRATES_IO_SOURCE => "crates.io",
        Some(source) => source,
    }
}

/// `name version: feature,feature` for each of `crates_read`, from the
/// resolved nodes of `metadata`.
///
/// # Errors
/// If the metadata is not the expected shape or lacks one of the crates.
pub fn features(metadata: &str, crates_read: &[String]) -> Result<Vec<String>, String> {
    let value: Value =
        serde_json::from_str(metadata).map_err(|error| format!("metadata: {error}"))?;
    let packages = value["packages"]
        .as_array()
        .ok_or("metadata has no packages")?;
    let nodes = value["resolve"]["nodes"]
        .as_array()
        .ok_or("metadata has no resolve.nodes (was --no-deps used?)")?;
    let resolved: BTreeMap<&str, Vec<&str>> = nodes
        .iter()
        .filter_map(|node| {
            let id = node["id"].as_str()?;
            let list = node["features"].as_array()?;
            Some((id, list.iter().filter_map(Value::as_str).collect()))
        })
        .collect();
    let mut lines = Vec::new();
    for entry in crates_read {
        let mut parts = entry.splitn(3, ' ');
        let (Some(name), Some(version), Some(source)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(format!("malformed lock entry `{entry}`"));
        };
        let mut candidates = packages.iter().filter(|package| {
            package["name"] == name
                && package["version"] == version
                && source_name(package["source"].as_str()) == source
        });
        let id = candidates
            .next()
            .and_then(|package| package["id"].as_str())
            .ok_or_else(|| format!("cargo metadata has no package `{entry}`"))?;
        if candidates.next().is_some() {
            return Err(format!("cargo metadata lists `{entry}` twice"));
        }
        let mut enabled = resolved
            .get(id)
            .cloned()
            .ok_or_else(|| format!("cargo metadata resolves no node for `{entry}`"))?;
        enabled.sort_unstable();
        lines.push(format!("{name} {version}: {}", enabled.join(",")));
    }
    lines.sort();
    Ok(lines)
}
