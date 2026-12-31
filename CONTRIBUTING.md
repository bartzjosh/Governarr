# Contributing to Governarr

Thank you for helping improve Governarr. Contributions are welcome from users of
Unraid, Tdarr and the wider self-hosted community.

## Before you start

1. Search existing issues and describe a focused change.
2. Fork the repository, then create a branch from the current default branch.
3. Use only fictitious or local test data. Do not submit actual hosts, API keys,
   passwords, logs containing tokens, media titles, or copies of runtime state.
4. For a security report, follow [SECURITY.md](SECURITY.md) rather than filing a public issue.

## Development

The supported deployment is Linux/Unraid with Docker. Python 3.12 is used by the
container; Node.js is used for the browser-side regression scripts. From a clean
checkout on Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -p 'test_*.py'
for test in tests/test_*.js; do node "$test"; done
python scripts/check_public_release.py
bash -n install.sh upgrade.sh enable-https.sh
```

Python tests use temporary state and mocked integrations. Never point tests at a
production environment. Changes to authentication, encryption, schedule rules,
or write permissions should include negative tests, stale-state tests and
rollback cases. For API adapters, distinguish unreachable, unauthorized,
unsupported and validated telemetry; never silently treat missing data as a
healthy zero. Add comments where invariants or external API assumptions matter.

## Pull requests

Include the user-facing problem, approach, tests, and any migration or risk.
Update the changelog and relevant documentation; add sanitized screenshots for
UI changes. Keep read-only behavior the default, and avoid bundling unrelated
refactors.

Maintainers should review all CI results and release audit output before tagging.
