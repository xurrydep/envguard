# envguard

**Fast, dependency-free secret and credential leak scanner for repositories.**

`envguard` scans source code, `.env` files and Git-tracked files for accidentally committed API keys, tokens and private keys. Findings are **always redacted** in reports, so running the scanner never leaks the secret it just found. Designed for local checks and CI pipelines.

## Why envguard?

- **Zero external dependencies:** Python 3.9+ standard library only.
- **Redacted by default:** Reports show only a masked preview (e.g. `AKIA****MNOP`), never the full credential.
- **Low false positives:** Generic key/value matches require high Shannon entropy and mixed character classes; common placeholders (`changeme`, `${VAR}`, `example`, `dummy`, ...) are ignored.
- **Git-aware:** `--git` scans only files tracked by Git, automatically respecting `.gitignore`.
- **CI-friendly:** Non-zero exit code when findings exceed `--fail-on`, plus `--json` output and fingerprint baselines for adopting it in existing repositories.
- **Cross-platform:** Windows, macOS and Linux.

## Installation

```bash
git clone https://github.com/xurrydep/envguard.git
cd envguard
python -m pip install .
```

Or run directly from the source tree:

```bash
python -m envguard.cli --help
```

> On some Windows setups the Python launcher is `py -3` instead of `python`.

## Usage

Scan the current directory:

```bash
envguard
```

Scan a specific path and fail CI on any finding:

```bash
envguard /path/to/project --fail-on medium
```

Scan only Git-tracked files (best for CI):

```bash
envguard . --git --json
```

Example output:

```text
envguard scan: 42 file(s) | 2 potential secret(s) (1 high, 1 medium)

[HIGH]   config/.env:7  aws-access-key-id
         AKIA****MNOP
[MEDIUM] settings.py:21  generic-secret
         aB3$****%jK1

Secrets are redacted. Review and rotate any real credentials before committing.
```

### Adopting envguard in an existing repository

Generate a secret-free baseline of current findings (only SHA-256 fingerprints are stored — no secret values):

```bash
envguard . --write-baseline .envguard-baseline.json
git add .envguard-baseline.json && git commit -m "Add envguard baseline"
```

Then enforce that **no new secrets** are introduced:

```bash
envguard . --git --baseline .envguard-baseline.json --fail-on medium
```

### GitHub Actions example

```yaml
- uses: actions/checkout@v4
- uses: actions/setup-python@v5
  with:
    python-version: "3.12"
- run: pip install envguard
- run: envguard . --git --baseline .envguard-baseline.json --fail-on medium
```

> If a real credential is ever detected, **rotate/revoke it first**, then remove it from the working tree and, if it was committed, from Git history (e.g. with `git filter-repo`).

## Built-in rules

| Rule ID | Severity | Detects |
| --- | --- | --- |
| `private-key` | high | PEM private key headers |
| `aws-access-key-id` | high | AWS access key IDs (`AKIA...`, `ASIA...`) |
| `github-token` | high | GitHub PATs (`ghp_`, `github_pat_`), OAuth/app tokens |
| `google-api-key` | high | Google API keys (`AIza...`) |
| `slack-token` | high | Slack tokens (`xox...`) |
| `stripe-secret-key` | high | Stripe live secret/restricted keys |
| `generic-secret` | medium | High-entropy value assigned to a secret-like key |

List rules at any time with `envguard --list-rules`.

## Options

| Option | Description |
| --- | --- |
| `ROOT [ROOT ...]` | Directories or files to scan (default: `.`) |
| `--git` | Scan only Git-tracked files in a single `ROOT` |
| `--min-entropy BITS` | Entropy threshold for generic secrets (default: `3.8`, range `0–8`) |
| `--max-file-size SIZE` | Skip files larger than `SIZE`, e.g. `512K`, `2MB` (default: `2MB`) |
| `--exclude PATTERN` | Exclude matching name or relative path; repeatable |
| `--no-default-excludes` | Disable default exclusions (`.git`, `.venv`, `node_modules`, `dist`, ...) |
| `--skip-hidden` | Skip dotfiles and hidden directories |
| `--follow-symlinks` | Follow symbolic links |
| `--baseline FILE` | Ignore findings listed in `FILE` |
| `--write-baseline FILE` | Save current findings as fingerprints and exit 0 |
| `--fail-on {none,medium,high}` | Minimum severity causing exit code `1` (default: `medium`) |
| `--list-rules` | Print built-in detection rules |
| `--json` | Print only a JSON report |
| `-q, --quiet` | Suppress human-readable output |
| `-v, --version` | Show version |

**Exit codes:** `0` clean / below threshold · `1` findings above threshold or read errors · `2` invalid usage.

## Development and tests

```bash
python -m unittest discover -s tests -v
python -m envguard.cli . --git --fail-on medium
```

```text
envguard/
├── envguard/
│   ├── __init__.py
│   ├── rules.py      # detection rules, entropy, redaction
│   ├── scanner.py    # file walking, matching, baselines
│   └── cli.py        # command-line interface
├── tests/
│   └── test_envguard.py
├── pyproject.toml
├── LICENSE
└── README.md
```

Bug reports and rule suggestions are welcome.

## License

MIT — see [LICENSE](LICENSE) for details.
