# Changelog

## 0.1.4 (2026-12-28)
- Security: fixes from the skills.sh Snyk audit (round 2).
- `get` now refuses when stdout is not a terminal unless you pass `--for-pipe`, so an agent tool call or script cannot read a value by accident. On a terminal it still needs `--show`. SKILL.md and README show `get --for-pipe <account> | program`. Breaking for scripts that called `get` in `$(...)`: add `--for-pipe`.

## 0.1.3 (2026-12-28)
- Security: fixes from the skills.sh Snyk audit.
- Secrets no longer pass through the model: new `capture` command that the user runs, taking the value from a hidden prompt, the clipboard (`--from-clipboard`) or a named env var (`--from-env`). It refuses to run without a terminal and has no value option. SKILL.md no longer has the agent put a pasted secret into a heredoc, and says never to ask for a secret in chat and to rotate one that was pasted.
- `delete` is no longer irreversible: it needs `--yes`, first writes a verified quarantine copy in the same vault (nothing is deleted if that fails), prints the restore command, and only touches services starting with `secret-guard` unless `--any-service` is given. New `restore` and `list --trash`. The tool never deletes from quarantine.
- SKILL.md: added "Untrusted input" and "Agent config files" sections and updated "What this skill touches".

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
