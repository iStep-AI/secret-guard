# Changelog

## 0.1.8 (2027-01-02)
- Security: the skills.sh rescan of 0.1.7 still flagged W007 (SKILL.md had a branch for a secret pasted into chat) and W013 (`hook --watch-once --apply` wrote without a terminal check).
- SKILL.md: the pasted-secret branch is gone. The rule is only: never ask for or accept a secret in chat; a value goes into the store only when the user runs `set <name>` in their own terminal.
- `hook --watch-once --apply` now needs a terminal like `redact --apply`. Without `--apply` it reports (masked) and changes nothing, so a schedule you set up yourself stays report-only.
- Tests: 107 -> 108 (+1 skipped, unchanged). New: watch-once --apply refused without a terminal, report-only still runs. The existing watch-once test now acts as the user at a terminal for its --apply calls; no assertion changed.

## 0.1.7 (2027-01-02)
- Security: fixes from the skills.sh Snyk audit (round 4).
- SKILL.md: the agent runs only read-only commands: `scan`, `redact` (dry run), `list` and `get --for-pipe`. It never asks for or accepts a secret in chat; if the user pastes one, it does not echo, store or use it, and tells them to rotate it and run `set NAME` in their own terminal. `redact --apply`, `capture`/`set` (incl. `--replace`), `delete`, `restore`, `hook --install`/`--force` and any cron/launchd sweep are gone from the agent instructions; the README lists them under "Run these yourself in Terminal".
- `redact --apply`, `capture` (every mode, incl. `--from-env`, `--from-clipboard` and `--replace`), `delete` and `restore` now refuse unless stdin and stderr are a terminal (for `redact - --apply`, stderr only). An agent tool call, script or pipe changes nothing. `hook --install` already did this.
- New `set NAME`: short form of `capture --name NAME`.
- Tests: 7 new (GatedWithoutTerminal: 5, SetAlias: 2). The test helper now simulates a terminal for the gated commands when a test passes no stdin (the tests of what those commands do act as the user); `redact - --apply` passes `tty=True` explicitly. No assertion changed.

## 0.1.6 (2026-12-29)
- Security: fixes from the skills.sh Snyk audit.
- `hook --install` (and `--force`, which only works with it) now refuses unless stdin and stderr are a terminal, with the same message style as `capture`: it changes the user's repo, so an agent tool call, script or pipe cannot run it and nothing is written. Printing the hook (`hook`) and `hook --watch-once` are unchanged and need no terminal.
- SKILL.md: a new "What you run, and what only the user runs" section. The agent runs only `scan`, `redact` (dry run; `--apply` only when the user asks), `get --for-pipe`, `list` and `hook --watch-once`, and never `capture`, `get --show`, `hook --install`, `delete` or `restore`: it tells the user the exact command. After editing a notes file the agent now dry-runs `redact` and asks before `--apply` instead of applying on its own.
- Tests: 1 new (install without a terminal is refused and writes no hook, with or without `--force`). The existing hook-install tests now simulate a terminal; no assertion changed.

## 0.1.5 (2026-12-29)
- Security: fixes from the skills.sh Snyk audit.
- SKILL.md: the agent never runs `get --show` and never runs `get` in a way that puts the value in the conversation. If the user wants to see a value, the skill tells them to run the command themselves in their own Terminal. `--show` stays a user-run terminal option in the README and SECURITY.md. New eval `user-wants-to-see-value`.
- `capture --replace` no longer overwrites silently: it first writes the same verified quarantine copy that `delete` uses (nothing is changed if that write fails), then prints the restore command. If the new value then fails its read-back check, the old value is put back. Shared `_quarantine` helper; 5 new tests.
- SKILL.md states that the git pre-commit hook is installed only when the user runs `hook --install` in their own Terminal (the agent never does), and how to remove it (delete `.git/hooks/pre-commit`).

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
