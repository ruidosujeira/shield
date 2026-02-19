# Contributing to Shield

Thanks for your interest in making npm installs safer. Here's how to get started.

## Setup

```bash
git clone https://github.com/ruidosujeira/shield.git
cd shield
cargo build
cargo test
```

Rust 1.80+ required (uses `LazyLock`).

## Good First Issues

These are scoped, well-defined tasks perfect for a first contribution:

### 1. Add `--json` output flag
**File:** `src/reporter.rs`, `src/cli.rs`

Add a `--json` flag that outputs the analysis as structured JSON instead of colored terminal text. Useful for CI pipelines and other tooling.

### 2. Add `--no-deps` flag to skip dependency scanning
**File:** `src/main.rs`, `src/cli.rs`

Some users only want to analyze the top-level package. Add a flag to skip the dependency fetching step.

### 3. Detect `node -e "..."` inline script execution
**File:** `src/analyzer.rs`

Some malicious packages use `node -e "require('child_process')..."` as a postinstall script. Add a pattern to flag `node -e` with suspicious inline code.

### 4. Add `--allowlist` file support
**File:** new `src/allowlist.rs`, `src/main.rs`

Let users maintain a `.shield-allow` file listing packages that have been reviewed and approved. Shield should skip analysis for allowlisted package@version pairs.

### 5. Support `devDependencies` scanning
**File:** `src/fetcher.rs`, `src/main.rs`, `src/cli.rs`

Currently only `dependencies` are scanned. Add an opt-in flag `--dev` to also check `devDependencies` for lifecycle scripts.

### 6. Add severity summary line
**File:** `src/reporter.rs`

After the full report, print a one-line summary: `"Found 7 CRITICAL, 2 WARN, 1 INFO findings across 3 scripts"`.

### 7. Cache registry responses
**File:** `src/fetcher.rs`

npm registry metadata rarely changes. Cache responses in `~/.cache/shield/` with a configurable TTL to speed up repeated runs.

### 8. Detect obfuscated strings
**File:** `src/analyzer.rs`

Flag `Buffer.from(..., 'base64')`, `atob()`, `String.fromCharCode()`, and hex-encoded strings as WARN — these are common obfuscation techniques in malicious packages.

## Pull Requests

- Keep PRs focused on a single change
- Add tests for new patterns or features
- Run `cargo test` and `cargo clippy` before submitting
- Follow existing code style — no need to reformat untouched code

## Architecture

```
Fetch tarball → Extract package.json + script files → Analyze patterns → Report → Prompt → Install
```

The analyzer (`src/analyzer.rs`) is the core. It uses regex patterns organized by category, with risk levels escalated based on pattern combinations. Adding new detection is usually just adding a regex + category to the `PATTERNS` array.

## Code of Conduct

Be kind, be constructive, be patient. We're all here to make the ecosystem safer.
