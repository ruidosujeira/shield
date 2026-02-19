use anyhow::Result;
use colored::Colorize;
use dialoguer::Confirm;

/// Ask the user whether to proceed with installation.
pub fn confirm_install(package: &str) -> Result<bool> {
    println!();
    let result = Confirm::new()
        .with_prompt(format!(
            "  {} Allow installation of {}?",
            "?".cyan().bold(),
            package.bold()
        ))
        .default(false)
        .interact()?;
    Ok(result)
}

/// Run `npm install <package> --ignore-scripts`, then optionally execute approved scripts.
pub fn run_install(package: &str) -> Result<()> {
    println!();
    println!(
        "  {} Running {} ...",
        "▶".cyan(),
        format!("npm install {package} --ignore-scripts").dimmed()
    );

    let status = std::process::Command::new("npm")
        .args(["install", package, "--ignore-scripts"])
        .status()?;

    if !status.success() {
        anyhow::bail!("npm install failed with exit code {}", status);
    }

    println!(
        "  {} {}",
        "✓".green().bold(),
        "Package installed successfully (lifecycle scripts were skipped).".green()
    );
    println!();

    Ok(())
}
