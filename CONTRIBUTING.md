# Contributing

Thanks for your interest in improving Cloud IAM Auditor.

## Development setup

Python 3.10 or newer is required.

```bash
python -m venv .venv
```

Activate the environment, then install the project with development dependencies:

```bash
python -m pip install --upgrade pip
pip install -e ".[dev]"
```

Run checks before opening a pull request:

```bash
pytest
ruff check .
```

## Contribution expectations

- Keep AWS operations read-only.
- Add unit tests for new rules and edge cases.
- Use mocked AWS responses in unit tests; never require personal AWS credentials in CI.
- Give each detection rule a stable ID and explain its evidence and remediation.
- Avoid logging credentials, secret values, or unnecessary account data.
- Document any additional AWS IAM permissions required by a feature.

## Pull requests

Use a focused branch and describe the problem, implementation, tests, and any security implications. Do not include real account identifiers, credentials, or customer data in fixtures.
