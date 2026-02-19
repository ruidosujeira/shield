use anyhow::{Context, Result};
use clap::Parser;
use colored::Colorize;

use shield::analyzer;
use shield::cli::{self, Cli, Command};
use shield::fetcher;
use shield::prompt;
use shield::report::ScriptReport;
use shield::reporter;

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Install { package } => cmd_install(&package),
    }
}

fn cmd_install(package_spec: &str) -> Result<()> {
    let (name, version) = cli::parse_package_spec(package_spec);

    // 1. Resolve package from npm registry
    println!(
        "\n  {} Fetching metadata for {} ...",
        "⟳".cyan(),
        name.bold()
    );

    let (resolved_version, tarball_url) = fetcher::resolve_tarball_url(name, version)
        .with_context(|| format!("Could not resolve package '{name}' from npm registry"))?;

    reporter::print_header(name, &resolved_version);

    // 2. Download and extract package.json + referenced scripts
    println!("  {} Downloading tarball...", "⟳".cyan());
    let contents = fetcher::fetch_tarball_contents(&tarball_url)
        .context("Failed to fetch and extract tarball")?;
    let pkg = &contents.manifest;

    // 3. Analyze the main package lifecycle scripts + their referenced source files
    let scripts = pkg.lifecycle_scripts();
    let mut script_analysis: Vec<ScriptReport> = Vec::new();

    for (script_name, script_content) in &scripts {
        // Analyze the script command itself
        let mut findings = analyzer::analyze_script(script_content);

        // Also analyze any referenced JS/SH files we extracted from the tarball
        let mut source_files: Vec<(&str, &str)> = Vec::new();
        for token in script_content.split_whitespace() {
            if token.ends_with(".js") || token.ends_with(".sh") || token.ends_with(".mjs") {
                if let Some(source) = contents.script_sources.get(token) {
                    let source_findings = analyzer::analyze_script(source);
                    findings.extend(source_findings);
                    source_files.push((token, source.as_str()));
                }
            }
        }

        // Deduplicate and re-sort
        findings.sort_by(|a, b| b.level.cmp(&a.level));

        script_analysis.push(ScriptReport {
            script_name,
            script_content,
            findings,
            source_files,
        });
    }

    reporter::print_script_reports(pkg, &script_analysis);

    // 4. Analyze direct dependencies
    let has_main_scripts = !script_analysis.is_empty();
    let any_main_risky = script_analysis
        .iter()
        .any(|r| !r.findings.is_empty());

    println!(
        "  {} Checking direct dependencies for lifecycle scripts...",
        "⟳".cyan()
    );

    let dep_manifests = fetcher::fetch_dependency_manifests(pkg);
    let mut any_dep_risky = false;

    for (dep_name, dep_version, dep_pkg) in &dep_manifests {
        reporter::print_separator();
        reporter::print_dependency_header(dep_name, dep_version);

        let dep_scripts = dep_pkg.lifecycle_scripts();
        let mut dep_reports: Vec<ScriptReport> = Vec::new();

        for (script_name, script_content) in &dep_scripts {
            let findings = analyzer::analyze_script(script_content);
            if !findings.is_empty() {
                any_dep_risky = true;
            }
            dep_reports.push(ScriptReport {
                script_name,
                script_content,
                findings,
                source_files: vec![],
            });
        }

        reporter::print_script_reports(dep_pkg, &dep_reports);
    }

    // 5. If nothing risky was found anywhere, print clean summary
    if !has_main_scripts && dep_manifests.is_empty() {
        reporter::print_all_clean();
    }

    reporter::print_separator();

    // 6. Prompt for confirmation
    if any_main_risky || any_dep_risky {
        if prompt::confirm_install(&format!("{name}@{resolved_version}"))? {
            prompt::run_install(&format!("{name}@{resolved_version}"))?;
        } else {
            println!(
                "\n  {} Installation cancelled.\n",
                "✗".red().bold()
            );
        }
    } else {
        // Safe package — still confirm but with a friendlier message
        println!(
            "\n  {} No risky scripts detected. Proceeding with install.\n",
            "✓".green().bold()
        );
        prompt::run_install(&format!("{name}@{resolved_version}"))?;
    }

    Ok(())
}

