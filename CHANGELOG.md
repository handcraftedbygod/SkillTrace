# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-29

### Added
- GitHub Action with SARIF output, pull request comments and `--compare-to`, plus a pre-commit hook.
- Scanning of remote git and GitHub URLs.
- Policy file (`.skilltrace.yml`) and `init` command.
- Local MCP server, `--inspect-mcp`, `--check-osv` and cross-skill correlation.
- Node and TypeScript sandboxing, and sleep skipping for delayed payloads.
- Grok as a semantic review provider.
- Static checks for hidden Unicode, hardcoded secrets, typosquatted and known-malicious dependencies, symlink escapes and auto-run hooks.
- Benchmark corpus and red-team tests.

### Changed
- The sandboxed skill runs as an unprivileged user with `no-new-privileges`.

### Fixed
- Several scanner, allowlist and sandbox tracing bypasses.
- False positives found by scanning public skill repos.

## [0.1.1] - 2026-08-08

### Fixed
- Broken images on the PyPI project page.

## [0.1.0] - 2026-08-07

### Added
- First PyPI release: static checks and a Docker sandbox that records file, process and network behavior.
- Multi-skill collection scans and `--static` mode.
- Optional `--semantic-review` and `--differential`.
- Terminal, HTML, JSON and Markdown reports.

[Unreleased]: https://github.com/handcraftedbygod/SkillTrace/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/handcraftedbygod/SkillTrace/releases/tag/v0.2.0
[0.1.1]: https://pypi.org/project/skilltrace/0.1.1/
[0.1.0]: https://pypi.org/project/skilltrace/0.1.0/
