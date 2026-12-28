# Changelog

## 0.1.0 (2026-12-28)

- Drop-in Node 24 GitHub Action (`using: 'node24'`) and local CLI wrapping pinned **Betterleaks v1.9.0** with fail-closed SHA-256 checksum verification.
- Seamless compatibility with existing `.gitleaks.toml`, `.gitleaksignore`, and `gitleaks:allow`, plus automatic shallow-clone (`fetch-depth: 0`) warning.
- Strict redaction across logs, SARIF 2.1.0 reports, GitHub Job Summary tables, and private-repo PR comments via `GITHUB_TOKEN` (no GHAS required).
- Optional `rules/modern-2026.toml` rules pack for 2026 AI & SaaS credentials with offline Ed25519 license verification.
