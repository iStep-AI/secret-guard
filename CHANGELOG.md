# Changelog

## 0.1.0 (2026-12-27)
- First release: the `secret-guard` skill and its single-file Python tool (no dependencies, no network calls).
- Commands: `scan`, `redact` (dry run by default, `--apply` to write), `get`, `list`, `hook` (pre-commit and one-shot sweep).
- Detects provider keys, source-host tokens, chat and cloud tokens, PEM private keys, JWTs, bearer headers, URL passwords and secret-named assignments.
- Vaults: macOS Keychain, Linux libsecret, 1Password, encrypted file. Every write is read back and checked before a file changes.
