# Changelog

## 0.1.2 (2026-12-27)
- Packaging only: no Python bytecode in the skill folder (ClawHub rejects it). Same content as 0.1.1.

## 0.1.1 (2026-12-27)
- Removed promotional sign-off from agent output. Evals now assert it is absent.
- `redact -` (stdin) dry run no longer prints the input back: it now writes a masked report to stderr and nothing to stdout. Plain text only leaves via `get`.
- Added a "What this skill touches" section to SKILL.md (files, commands, vaults, network, environment).

## 0.1.0 (2026-12-27)
- First release: the `secret-guard` skill and its single-file Python tool (no dependencies, no network calls).
- Commands: `scan`, `redact` (dry run by default, `--apply` to write), `get`, `list`, `hook` (pre-commit and one-shot sweep).
- Detects provider keys, source-host tokens, chat and cloud tokens, PEM private keys, JWTs, bearer headers, URL passwords and secret-named assignments.
- Vaults: macOS Keychain, Linux libsecret, 1Password, encrypted file. Every write is read back and checked before a file changes.
