# secretsweep 🔍

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/tests-5%20passing-brightgreen?style=for-the-badge)
![License](https://img.shields.io/badge/license-MIT-blue?style=for-the-badge)
![Dependencies](https://img.shields.io/badge/dependencies-none-orange?style=for-the-badge)

A tiny **local** secret scanner for codebases. It catches leaked credentials
*before* you push — cloud keys, tokens, private keys, and high-entropy
assignments — with zero dependencies and zero network calls. Your code never
leaves your machine.

## Why

One committed API key can be scraped within minutes of a public push.
`secretsweep` is a fast pre-push / CI check you can read in one sitting:
pattern rules for known credential formats plus Shannon-entropy analysis for
generic `api_key = "..."` assignments.

## Usage

```bash
python3 secretsweep.py .            # scan current directory
python3 secretsweep.py src/ --json  # machine-readable output for CI
python3 secretsweep.py . --entropy 4.0
```

Exit code is `1` when findings exist, `0` when clean — drop it into a
pre-commit hook or CI step as-is.

```text
src/config.py:12  [aws-access-key]  AKIA…LE
src/auth.py:4     [high-entropy-assignment]  kX9$…W8
```

Suppress a known-safe line with a trailing comment:

```python
EXAMPLE_KEY = "AKIA..."  # secretsweep:allow
```

## What it detects

| Rule | Example format |
|---|---|
| AWS access keys | `AKIA…` |
| GitHub tokens | `ghp_…`, `gho_…` |
| Private key headers | `-----BEGIN … PRIVATE KEY-----` |
| Slack / Google API keys | `xoxb-…`, `AIza…` |
| JWTs | `eyJ….eyJ….…` |
| High-entropy assignments | `secret = "…"` with entropy ≥ 4.5 |

Placeholders (`your-api-key`, `changeme`, …), binary files, and vendored
directories (`node_modules`, `.git`, …) are skipped. Findings are previewed
redacted — the tool never prints a full secret.

## Tests

```bash
python3 -m unittest discover tests
```

## Honest limits

Pattern + entropy scanning is a safety net, not a guarantee: it cannot catch
every secret format, and a clean scan does not prove a repo is safe. If a
real secret was ever committed, rotate it — deleting the line is not enough.

## License

MIT
