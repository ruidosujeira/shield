use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "shield",
    about = "Intercept npm installs and analyze lifecycle scripts before execution",
    version
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Analyze and install an npm package safely
    Install {
        /// Package name (optionally with @version)
        package: String,
    },
}

/// Parse a package string like "esbuild" or "esbuild@0.19.0" into (name, optional version).
pub fn parse_package_spec(spec: &str) -> (&str, Option<&str>) {
    // Handle scoped packages: @scope/name or @scope/name@version
    if spec.starts_with('@') {
        if let Some(pos) = spec[1..].find('@') {
            let pos = pos + 1; // adjust for the slice offset
            (&spec[..pos], Some(&spec[pos + 1..]))
        } else {
            (spec, None)
        }
    } else if let Some(pos) = spec.find('@') {
        (&spec[..pos], Some(&spec[pos + 1..]))
    } else {
        (spec, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_name() {
        assert_eq!(parse_package_spec("lodash"), ("lodash", None));
    }

    #[test]
    fn test_parse_name_with_version() {
        assert_eq!(
            parse_package_spec("esbuild@0.19.0"),
            ("esbuild", Some("0.19.0"))
        );
    }

    #[test]
    fn test_parse_scoped_package() {
        assert_eq!(
            parse_package_spec("@babel/core"),
            ("@babel/core", None)
        );
    }

    #[test]
    fn test_parse_scoped_with_version() {
        assert_eq!(
            parse_package_spec("@babel/core@7.0.0"),
            ("@babel/core", Some("7.0.0"))
        );
    }
}
