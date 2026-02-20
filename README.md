# shield

**Intercept npm installs. Analyze lifecycle scripts. Block supply chain attacks.**

![Rust](https://img.shields.io/badge/built%20with-Rust-orange)
![License](https://img.shields.io/badge/license-MIT-blue)
![Version](https://img.shields.io/badge/version-0.1.0-green)

Shield fetches npm packages, statically analyzes `preinstall`, `install`, and `postinstall` scripts — including referenced source files — and shows you exactly what they do before anything executes.

![shield analyzing esbuild](assets/demo.gif)

## Why

npm lifecycle scripts run arbitrary code on your machine during `npm install`. This is the #1 vector for supply chain attacks in the JavaScript ecosystem. Packages can:

- Exfiltrate `~/.ssh`, `~/.aws`, `~/.npmrc`
- Download and execute remote binaries
- Read environment variables (`$AWS_SECRET_ACCESS_KEY`, `$GITHUB_TOKEN`)
- Spawn child processes to establish reverse shells

Shield catches all of this **before** any code runs.

## Install

```bash
cargo install --path .
```

Or build from source:

```bash
git clone https://github.com/ruidosujeira/shield.git
cd shield
cargo build --release
# Binary at target/release/shield
```

## Usage

```bash
shield install <package>
```

That's it. Shield will:

1. Fetch the package tarball from the npm registry (nothing executes)
2. Extract `package.json` and any scripts referenced by lifecycle hooks
3. Run static analysis against 30+ risk patterns
4. Show a color-coded risk report
5. Ask for your confirmation
6. If approved, run `npm install --ignore-scripts`

### Examples

```bash
# Safe package — installs immediately
shield install lodash

# Dangerous — flags binary download + exec
shield install esbuild

# Dangerous — flags Chromium download
shield install puppeteer

# Scoped packages work too
shield install @babel/core

# Pin a version
shield install esbuild@0.19.0
```

## Risk Levels

| Level | Meaning | Trigger |
|-------|---------|---------|
| 🔴 **CRITICAL** | Likely malicious or high-risk | Network + exec combined, binary downloads, access to `~/.ssh` `~/.aws` `~/.config` |
| 🟡 **WARN** | Suspicious, review carefully | Network requests only, exec only, environment variable access |
| 🟢 **INFO** | Benign | File copies within project directory |

## Detection Patterns

Shield scans for **6 categories** of risky behavior:

- **Network requests** — `curl`, `wget`, `fetch()`, `http`/`https` modules, `axios`, `got`, `node-fetch`
- **Child process execution** — `exec()`, `spawn()`, `execSync()`, `child_process`, `eval()`
- **Environment access** — `process.env`, `$HOME`, `$PATH`, `$AWS*`, `$SECRET*`, `$TOKEN`, `$API_KEY`
- **Sensitive filesystem** — `~/.ssh`, `~/.aws`, `~/.config`, `~/.npmrc`, `~/.gnupg`, `/etc/passwd`, `/etc/shadow`
- **Binary downloads** — URLs ending in `.exe`, `.bin`, `.sh`, `.msi`, `.dmg`, `.deb`, `.rpm`, or piped to `bash`/`sh`
- **Project filesystem** — `fs.copy`, `fs.rename`, `fs.writeFile` (flagged as INFO, not risky)

Risk levels escalate based on combinations: network + exec = CRITICAL, even if each alone would be WARN.

## Deep Analysis

Shield doesn't just read the `"postinstall"` string — if the script references a file like `node install.js`, Shield extracts that file from the tarball and analyzes its source code too. This catches packages like `esbuild` that hide the actual download logic in a separate file.

## Development

```bash
# Run tests
cargo test

# Run with debug output
cargo run -- install <package>

# Build release
cargo build --release
```

### Project Structure

```
src/
├── main.rs        # CLI entry, orchestration
├── cli.rs         # Argument parsing (clap)
├── fetcher.rs     # npm registry + tarball download/extraction
├── manifest.rs    # package.json deserialization
├── analyzer.rs    # Static pattern analysis engine
├── report.rs      # Report data structures
├── reporter.rs    # Colored terminal output
└── prompt.rs      # User confirmation + npm install
```

## Roadmap

- [ ] pnpm and yarn support
- [ ] GitHub Action for CI integration
- [ ] `--ci` mode (non-interactive, exit code based on findings)
- [ ] Sandboxed script execution as alternative to blocking
- [ ] Transitive dependency scanning (full dependency tree)
- [ ] SBOM generation from analysis results

See [CONTRIBUTING.md](CONTRIBUTING.md) for good first issues to get started.

## License

MIT
