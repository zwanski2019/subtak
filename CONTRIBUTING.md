# Contributing to subtak

Bug reports, fingerprint/payload updates and pull requests are welcome.

## Dev setup

```bash
git clone https://github.com/zwanski2019/subtak
cd subtak
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
subtak --help
```

The tool is one file, `subtak.py`, with its runtime dependencies (dnspython httpx) declared in `pyproject.toml`.

## Before you open a PR

- `ruff check --select E9,F63,F7,F82 .` and `python -m py_compile subtak.py` pass (CI runs the same, plus `subtak --help`).
- Keep the change small and focused, and say how you tested it: a local fixture, a lab you control, or a target you are authorised to test.
- Never include real customer data, credentials, session cookies or unredacted third-party targets in issues, PRs or test fixtures.
- Add a line under `Unreleased` in [CHANGELOG.md](CHANGELOG.md).

## Reporting bugs

Open an issue with the bug report template: the exact command, the Python and dependency versions, the expected versus actual result, and sanitised output.

Security problems in subtak itself go through [SECURITY.md](SECURITY.md), not a public issue.
