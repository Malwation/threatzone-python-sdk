# AGENTS.md

## Purpose

The Threat.Zone Python SDK. It wraps the Public API of the Threat.Zone malware analysis platform.

## Commands

Run this gate before every commit:

```bash
uv run ruff check src/ tests/ && uv run ruff format --check src/ tests/ && uv run mypy src/threatzone && uv run pytest tests/ -q --tb=short --cov=src/threatzone --cov-fail-under=75
```

## Test host rule

Tests use only these hosts:

- `https://test.threat.zone`
- `https://fake.threat.zone/public-api`

Do not call a real API host from a test.

## Base URL rule

The default base URL is `https://app.threat.zone/public-api`. Keep it in `src/threatzone/_constants.py`. Do not add another default.

## Code comments

Do not add code comments. The only exception is a one-line comment that explains why. Write it in plain English.

## Commits

Use one Conventional Commits line, for example `feat: add tag routes`. Do not add a co-author or AI attribution line.

## Public API contract

The source of these rules is `agents/rules/public-api-contract.md` in the Threat.Zone platform repository. This section copies the client rules PAC-31 to PAC-35.

- PAC-31: Treat an unknown `level` value as a final level, not as pending.
- PAC-32: Teach the SDK a new enum value before the API sends it.
- PAC-33: Response Literals are open (`Literal[...] | str`). Request parameters use closed Literals. A new response field is optional.
- PAC-34: The SDK release ships on the same day as the API release that changes the contract. The platform pins the released SDK commit.
- PAC-35: Client defaults are safe. The SDK verifies TLS by default.
