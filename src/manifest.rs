use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Debug, Deserialize, Default)]
pub struct PackageJson {
    pub name: Option<String>,
    pub version: Option<String>,
    #[serde(default)]
    pub scripts: HashMap<String, String>,
    #[serde(default)]
    pub dependencies: HashMap<String, String>,
    #[serde(rename = "devDependencies", default)]
    pub dev_dependencies: HashMap<String, String>,
}

/// The lifecycle scripts we care about.
pub const LIFECYCLE_SCRIPTS: &[&str] = &["preinstall", "install", "postinstall"];

impl PackageJson {
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        serde_json::from_slice(data).context("Failed to parse package.json")
    }

    /// Return only the lifecycle scripts that are present.
    pub fn lifecycle_scripts(&self) -> Vec<(&str, &str)> {
        LIFECYCLE_SCRIPTS
            .iter()
            .filter_map(|&key| {
                self.scripts.get(key).map(|val| (key, val.as_str()))
            })
            .collect()
    }

    pub fn display_name(&self) -> String {
        match (&self.name, &self.version) {
            (Some(n), Some(v)) => format!("{n}@{v}"),
            (Some(n), None) => n.clone(),
            _ => "unknown".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_minimal() {
        let json = r#"{"name": "test", "version": "1.0.0"}"#;
        let pkg = PackageJson::from_bytes(json.as_bytes()).unwrap();
        assert_eq!(pkg.name.as_deref(), Some("test"));
        assert!(pkg.lifecycle_scripts().is_empty());
    }

    #[test]
    fn test_lifecycle_scripts() {
        let json = r#"{
            "name": "test",
            "scripts": {
                "postinstall": "node setup.js",
                "test": "jest"
            }
        }"#;
        let pkg = PackageJson::from_bytes(json.as_bytes()).unwrap();
        let scripts = pkg.lifecycle_scripts();
        assert_eq!(scripts.len(), 1);
        assert_eq!(scripts[0], ("postinstall", "node setup.js"));
    }
}
