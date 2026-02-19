use colored::Colorize;

use crate::analyzer::RiskLevel;
use crate::manifest::PackageJson;
use crate::report::ScriptReport;

/// Print findings for a set of lifecycle scripts.
pub fn print_script_reports(pkg: &PackageJson, reports: &[ScriptReport]) {
    let name = pkg.display_name();

    if reports.is_empty() {
        println!(
            "\n{}",
            format!("  {name} — no lifecycle scripts detected").green()
        );
        println!("{}", "  This package appears safe to install.\n".green());
        return;
    }

    for report in reports {
        println!();
        println!(
            "  {} {} script detected:",
            "⚠".yellow(),
            report.script_name.bold()
        );

        if report.findings.is_empty() {
            println!("    {} no risky patterns found", "🟢 INFO:".green());
        } else {
            for finding in &report.findings {
                match finding.level {
                    RiskLevel::Critical => {
                        println!(
                            "    {} {} (matched: {})",
                            "🔴 CRITICAL:".red().bold(),
                            finding.description,
                            finding.matched.dimmed()
                        );
                    }
                    RiskLevel::Warn => {
                        println!(
                            "    {} {} (matched: {})",
                            "🟡 WARN:".yellow().bold(),
                            finding.description,
                            finding.matched.dimmed()
                        );
                    }
                    RiskLevel::Info => {
                        println!(
                            "    {} {} (matched: {})",
                            "🟢 INFO:".green(),
                            finding.description,
                            finding.matched.dimmed()
                        );
                    }
                }
            }
        }

        println!();
        println!("  {} {}", "Raw script:".dimmed(), report.script_content);

        // Show referenced source file analysis
        for (file_path, _) in &report.source_files {
            println!(
                "  {} analyzed referenced file: {}",
                "↳".dimmed(),
                file_path.bold()
            );
        }
    }
}

/// Print a summary header line.
pub fn print_header(name: &str, version: &str) {
    println!();
    println!(
        "  {} {} {}",
        "shield".bold().cyan(),
        "analyzing".dimmed(),
        format!("{name}@{version}...").bold()
    );
}

/// Print a dependency sub-header.
pub fn print_dependency_header(dep_name: &str, dep_version: &str) {
    println!();
    println!(
        "  {} {} {}",
        "↳".dimmed(),
        "dependency".dimmed(),
        format!("{dep_name}@{dep_version}").bold()
    );
}

/// Print a separator line.
pub fn print_separator() {
    println!("  {}", "─".repeat(60).dimmed());
}

/// Print a clean summary when nothing was found.
pub fn print_all_clean() {
    println!();
    println!(
        "  {} {}",
        "✓".green().bold(),
        "No risky lifecycle scripts detected across the package and its dependencies."
            .green()
    );
    println!();
}
