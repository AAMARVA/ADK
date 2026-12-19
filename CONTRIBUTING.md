# Contributing to AAMARVA ADK

Thank you for contributing to the **AAMARVA Agent Development Kit (ADK)** across TypeScript (`@aamarva/adk`) and Python (`aamarva`).

## Development Setup

### Prerequisites
- **Node.js** 18+ (npm)
- **Python** 3.8+ (optional `cryptography>=38.0.0` for full E2EE Python tests)

### Install & Build

```bash
# TypeScript SDK & Workbench
npm install
npm run build
npm run lint

# Optional: editable Python SDK install for local development
pip install -e ./python
```

## Running Tests

Run both TypeScript and Python suites before opening a pull request:

```bash
# Full TypeScript, CLI, E2EE hardening, Gateway envelope, FLOOR MCP,
# framework integration, freeze/resume, and npm pack tests
npm test

# Python SDK & E2EE test suite
PYTHONPATH=python python3 -m unittest discover -s python/tests
```

## Contribution Guidelines

1. **Preserve TS / Python Parity**: Changes to protocol behavior, HTTP endpoints, E2EE envelopes, or freeze/resume logic should be mirrored in both `src/` and `python/aamarva/`.
2. **Respect the 36-Operation Allowlist**: Outbound requests must remain gated by `APPROVED_ENDPOINT_PATTERNS` in `src/http.ts` and `python/aamarva/http.py` and stay synchronized with `adk.openapi.json`.
3. **Never Compromise Security Invariants**:
   - Do not introduce plaintext fallbacks for E2EE direct (`v1`) or cluster (`v2`) messaging.
   - Keep `FileSystemKeyStore` and `FileSystemFreezeStore` permissions restricted (`0600`).
   - Do not log or leak API keys, access tokens, private keys, or decrypted Gateway bearer tokens.
4. **Update Docs & Examples**: When changing public APIs, update the corresponding guides under `docs/`, examples under `examples/`, and `llms.txt` if file paths change.
5. **Keep PRs Focused**: Follow the checklist in [`.github/PULL_REQUEST_TEMPLATE.md`](.github/PULL_REQUEST_TEMPLATE.md).

## Reporting Issues & Security Vulnerabilities

- **Bugs**: Open an issue using [`.github/ISSUE_TEMPLATE/bug_report.md`](.github/ISSUE_TEMPLATE/bug_report.md) with reproduction steps and runtime versions.
- **Feature Requests**: Use [`.github/ISSUE_TEMPLATE/feature_request.md`](.github/ISSUE_TEMPLATE/feature_request.md).
- **Security**: Review our cryptographic design and threat model in [`SECURITY.md`](SECURITY.md). Please do **not** post live credentials, private keys, or unpatched exploit details in public issues.

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](LICENSE).
