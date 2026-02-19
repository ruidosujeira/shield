use anyhow::{bail, Context, Result};
use flate2::read::GzDecoder;
use std::io::Read;
use tar::Archive;

use crate::manifest::PackageJson;

const REGISTRY_URL: &str = "https://registry.npmjs.org";

/// Metadata returned by the npm registry for a specific package version.
#[derive(Debug, serde::Deserialize)]
struct VersionDist {
    tarball: String,
}

#[derive(Debug, serde::Deserialize)]
struct VersionMeta {
    dist: VersionDist,
}

#[derive(Debug, serde::Deserialize)]
struct RegistryMeta {
    #[serde(rename = "dist-tags")]
    dist_tags: Option<std::collections::HashMap<String, String>>,
    versions: Option<std::collections::HashMap<String, VersionMeta>>,
}

/// Fetch package metadata and resolve the tarball URL for the given version (or latest).
pub fn resolve_tarball_url(name: &str, version: Option<&str>) -> Result<(String, String)> {
    let url = format!("{REGISTRY_URL}/{name}");
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()?;

    let resp = client
        .get(&url)
        .header("Accept", "application/json")
        .send()
        .with_context(|| format!("Failed to fetch registry metadata for {name}"))?;

    if !resp.status().is_success() {
        bail!(
            "npm registry returned {} for package '{name}'",
            resp.status()
        );
    }

    let meta: RegistryMeta = resp
        .json()
        .context("Failed to parse registry response JSON")?;

    let resolved_version = match version {
        Some(v) => v.to_string(),
        None => {
            let tags = meta
                .dist_tags
                .as_ref()
                .context("No dist-tags found in registry metadata")?;
            tags.get("latest")
                .context("No 'latest' tag found")?
                .clone()
        }
    };

    let versions = meta
        .versions
        .as_ref()
        .context("No versions found in registry metadata")?;
    let version_meta = versions
        .get(&resolved_version)
        .with_context(|| format!("Version {resolved_version} not found for {name}"))?;

    Ok((resolved_version, version_meta.dist.tarball.clone()))
}

/// Result of extracting a tarball: the manifest plus any referenced script sources.
pub struct TarballContents {
    pub manifest: PackageJson,
    /// Map of relative file paths to their contents (for script files referenced in lifecycle hooks).
    pub script_sources: std::collections::HashMap<String, String>,
}

/// Download and extract `package.json` and referenced scripts from a tarball URL.
pub fn fetch_tarball_contents(tarball_url: &str) -> Result<TarballContents> {
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()?;

    let resp = client
        .get(tarball_url)
        .send()
        .with_context(|| format!("Failed to download tarball from {tarball_url}"))?;

    if !resp.status().is_success() {
        bail!("Tarball download returned {}", resp.status());
    }

    let bytes = resp.bytes().context("Failed to read tarball bytes")?;
    extract_tarball_contents(&bytes)
}

/// For backward compatibility.
pub fn fetch_package_json(tarball_url: &str) -> Result<PackageJson> {
    Ok(fetch_tarball_contents(tarball_url)?.manifest)
}

/// Extract package.json and JS/SH script files from raw .tgz bytes.
fn extract_tarball_contents(tgz_bytes: &[u8]) -> Result<TarballContents> {
    // First pass: extract package.json
    let manifest = extract_package_json_from_tarball(tgz_bytes)?;

    // Determine which files are referenced by lifecycle scripts
    let referenced_files: Vec<String> = manifest
        .lifecycle_scripts()
        .iter()
        .flat_map(|(_, script)| extract_script_file_refs(script))
        .collect();

    if referenced_files.is_empty() {
        return Ok(TarballContents {
            manifest,
            script_sources: std::collections::HashMap::new(),
        });
    }

    // Second pass: extract referenced files
    let gz = GzDecoder::new(tgz_bytes);
    let mut archive = Archive::new(gz);
    let mut script_sources = std::collections::HashMap::new();

    for entry in archive.entries().context("Failed to read tar entries")? {
        let mut entry = entry.context("Failed to read tar entry")?;
        let path = entry.path().context("Failed to read entry path")?;
        let path_str = path.to_string_lossy().to_string();

        // npm tarballs prefix with "package/"
        let relative = path_str
            .strip_prefix("package/")
            .unwrap_or(&path_str);

        if referenced_files.iter().any(|r| relative == r || relative.ends_with(r)) {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf).ok();
            if let Ok(content) = String::from_utf8(buf) {
                script_sources.insert(relative.to_string(), content);
            }
        }
    }

    Ok(TarballContents {
        manifest,
        script_sources,
    })
}

/// Extract package.json from raw .tgz bytes.
pub fn extract_package_json_from_tarball(tgz_bytes: &[u8]) -> Result<PackageJson> {
    let gz = GzDecoder::new(tgz_bytes);
    let mut archive = Archive::new(gz);

    for entry in archive.entries().context("Failed to read tar entries")? {
        let mut entry = entry.context("Failed to read tar entry")?;
        let path = entry.path().context("Failed to read entry path")?;
        let path_str = path.to_string_lossy();

        // npm tarballs put everything under a `package/` prefix
        if path_str == "package/package.json" || path_str.ends_with("/package.json") {
            // Only match the root package.json, not nested ones
            let depth = path_str.matches('/').count();
            if depth == 1 {
                let mut buf = Vec::new();
                entry
                    .read_to_end(&mut buf)
                    .context("Failed to read package.json from tarball")?;
                return PackageJson::from_bytes(&buf);
            }
        }
    }

    bail!("No package.json found in tarball")
}

/// Extract file paths referenced in a lifecycle script command.
/// e.g. "node install.js" -> ["install.js"], "node scripts/setup.js" -> ["scripts/setup.js"]
fn extract_script_file_refs(script: &str) -> Vec<String> {
    let mut refs = Vec::new();
    for token in script.split_whitespace() {
        if token.ends_with(".js") || token.ends_with(".sh") || token.ends_with(".mjs") {
            refs.push(token.to_string());
        }
    }
    refs
}

/// Fetch the package.json for each direct dependency listed in a manifest.
/// Returns a list of (dep_name, dep_version, PackageJson) for deps that have lifecycle scripts.
pub fn fetch_dependency_manifests(
    pkg: &PackageJson,
) -> Vec<(String, String, PackageJson)> {
    let mut results = Vec::new();

    for (dep_name, _version_range) in &pkg.dependencies {
        match resolve_tarball_url(dep_name, None) {
            Ok((version, tarball_url)) => match fetch_package_json(&tarball_url) {
                Ok(dep_pkg) => {
                    if !dep_pkg.lifecycle_scripts().is_empty() {
                        results.push((dep_name.clone(), version, dep_pkg));
                    }
                }
                Err(e) => {
                    eprintln!("  Warning: could not fetch tarball for {dep_name}: {e}");
                }
            },
            Err(e) => {
                eprintln!("  Warning: could not resolve {dep_name}: {e}");
            }
        }
    }

    results
}
