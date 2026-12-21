# Changelog

All notable changes to subtak. Dates are from the git history.

## Unreleased

### Added
- `pyproject.toml`: install with `pipx install git+https://github.com/zwanski2019/subtak` and run `subtak`. Dependencies: `dnspython>=2.0`, `httpx>=0.23,<0.28` (the code passes `proxies=` to `httpx.Client`, which httpx 0.28 removed).
- Terminal demo of the real `--help` (`assets/demo.svg`).
- CI smoke test (compile, syntax lint, `subtak --help` on Python 3.9, 3.11, 3.13).
- CONTRIBUTING.md, SECURITY.md, issue and PR templates.

### Changed
- README restructured: install, usage with flag table, how it works, verdicts and their limits.

### Removed
- `subtak README.md`, an older duplicate of README.md.

## 2026-12-17
- README: explained the SAFE verdict and incomplete probe states; verdicts versus confidence; operational behaviour and result limits (#1, #2).

## 2026-12-14
- Added the MIT license.

## 2026-05-22
- First public version: single-file subdomain takeover scanner (`subtak.py`) with recursive CNAME resolution, 17 provider fingerprints, cloud IP tagging and JSON report.
