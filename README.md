<p align="center">
  <a href="https://github.com/iStep-AI/secret-guard/actions/workflows/test.yml"><img src="https://github.com/iStep-AI/secret-guard/actions/workflows/test.yml/badge.svg" alt="tests"></a>
  <img src="https://img.shields.io/badge/Claude-skill-C6FF3D?labelColor=07080B" alt="Claude skill">
  <img src="https://img.shields.io/badge/OpenClaw-ClawHub-C6FF3D?labelColor=07080B" alt="OpenClaw ClawHub">
  <img src="https://img.shields.io/badge/license-MIT-C6FF3D?labelColor=07080B" alt="MIT license">
</p>

# iStep Secret Guard

Keeps API keys, tokens and passwords out of your AI agent's memory files, notes and logs. It finds each secret, moves it into your OS secret store, and leaves a pointer like `[secret in Keychain: secret-guard/openai-key-1]`. The agent can read a secret back on purpose with one command.

![A memory file before and after: keys in plain text on the left, pointers on the right](assets/demo.png)

*A real run on macOS (synthetic keys): 17 secrets in 5 files moved to the Keychain, one repeated key stored once, the git SHA, UUID and placeholders left alone. Full transcript: [assets/real-run.txt](assets/real-run.txt).*

Agents copy secrets into memory all the time: a key from a chat, a token from a log, a password from a note. Those files get synced, backed up, committed and read by other agents. Secret Guard stops that, and it is a single Python file with no dependencies and no network calls.

## Install

**Claude Code**

```
/plugin marketplace add iStep-AI/secret-guard
/plugin install secret-guard@istep-secret-guard
```

**Claude.ai**

Download `secret-guard-skill.zip` from the [latest release](https://github.com/iStep-AI/secret-guard/releases/latest). In Claude.ai go to Settings, Capabilities, Skills, and upload the zip.

**OpenClaw / ClawHub**

```
clawhub install @istep/secret-guard
```

**Other agents** (Cursor, Codex, and others that read the skills format)

```
npx skills add iStep-AI/secret-guard
```

**Just the script** (any agent, or by hand): copy `skills/secret-guard/scripts/secret_guard.py`. It needs Python 3.9+.

## Try it

Ask your agent: *"Check my memory folder for leaked keys."* The agent runs only the read-only commands:

```
python3 secret_guard.py scan ./memory                 # report, values masked. exit 1 if any
python3 secret_guard.py redact ./memory               # dry run: shows what would move, changes nothing
python3 secret_guard.py get --for-pipe openai-key-1   # print one value into a pipe (for scripts)
python3 secret_guard.py list                          # names this tool stored
```

### Run these yourself in Terminal

Everything below changes your secret store, your files or your repo. Since 0.1.7 each of these refuses to run without a terminal (stdin and stderr must be a TTY), so an agent tool call, a script or a pipe changes nothing. The agent's skill instructions do not include them.

Move the secrets the dry run found into the vault and leave pointers:

```
python3 secret_guard.py redact ./memory --apply
```

Store a secret you have in hand (the value goes to a hidden prompt, never to an agent). Never paste a secret into an agent chat; if you did, rotate it and store the new value this way:

```
python3 secret_guard.py set staging-db-password                       # hidden prompt
python3 secret_guard.py set gh-token --from-clipboard --clear-clipboard
python3 secret_guard.py set gh-token --from-env GH_TOKEN              # names the variable, not the value
python3 secret_guard.py set staging-db-password --replace             # new value; the old one goes to quarantine
```

`set NAME` is the short form of `capture --name NAME`. It has no option that takes the value on the command line. `--replace` first writes a verified quarantine copy of the old value (if that fails, nothing changes) and prints the restore command.

Remove a secret you stored (restorable, nothing is destroyed):

```
python3 secret_guard.py delete openai-key-1 --yes     # moves it to quarantine, prints the restore command
python3 secret_guard.py list --trash                  # what can be restored
python3 secret_guard.py restore secret-guard.trash/openai-key-1.20261227T233500
```

`delete` only touches services that start with `secret-guard` unless you add `--any-service`, and it never deletes from quarantine.

Use a secret without ever showing it:

```
OPENAI_API_KEY="$(python3 secret_guard.py get --for-pipe openai-key-1)" ./run-the-job.sh
```

`get` refuses to print to a terminal unless you add `--show` (run it yourself in your own Terminal; an agent should never run it), and refuses when stdout is not a terminal unless you add `--for-pipe`, so a value does not end up in your scrollback or an agent transcript by accident.

Block secrets from reaching git:

```
python3 secret_guard.py hook --install --repo .       # pre-commit hook (needs a terminal)
python3 secret_guard.py scan --staged                  # what the hook runs
```

It writes one file, `<repo>/.git/hooks/pre-commit`. An existing hook that is not ours is left alone unless you add `--force`, and then it is kept as `pre-commit.old`. To remove it, delete that file (with `--force`, also move `pre-commit.old` back).

A regular sweep: `hook --watch-once ./memory` reports (masked) secrets in files changed since the last applied pass; it changes nothing, so it can run from a schedule you set up yourself (cron, launchd). To move what it found, run `hook --watch-once ./memory --apply` or `redact ... --apply` in your own terminal: since 0.1.8 every write path needs a terminal. It starts no daemon.

## What it detects

| Type | Examples |
|---|---|
| Provider keys | OpenAI `sk-` / `sk-proj-`, Anthropic `sk-ant-`, Google `AIza…`, Stripe `sk_live_` / `rk_live_` / `whsec_`, SendGrid, Hugging Face, npm |
| Source hosts | GitHub `ghp_` / `github_pat_` / `gho_…`, GitLab `glpat-` |
| Chat and cloud | Slack `xox…` and webhook URLs, Discord bot tokens, Telegram bot tokens, AWS `AKIA…` plus its 40-character secret next to it |
| Credentials | PEM private key blocks (multi-line, or `\n`-escaped in JSON), JWTs, `Authorization: Bearer …`, `scheme://user:password@host` |
| Assignments | `password`, `secret`, `token`, `api_key`, `access_key`, `private_key`, `credentials` set to a value (`=`, `:`, JSON, YAML, `.env`, markdown `**Password:** …`), and "the password is …" written in a sentence |

Low false positives are a feature. Assignments need entropy and character variety, and these are left alone (see [`tests/test_detectors.py`](tests/test_detectors.py)): UUIDs, git SHAs, lockfile integrity hashes, placeholders (`sk-xxxx`, `your-api-key-here`, `<token>`, `${VAR}`, `changeme`, AWS's documented `…EXAMPLE` key), code that reads a secret from somewhere else (`os.environ[...]`, `settings.TOKEN`), numbers and names like `max_tokens`, public keys, and pointers it already wrote.

Checked for false positives on code nobody wrote for this tool: Python's standard library (about 3,000 files) gives 15 test PEM keys and one documentation example; a 43,557-file npm tree gives 4 hits, all harmless (it took about a minute). Minified bundles, constants (`password=KEY_PASSWORD`), references (`env:FOO`, `op://…`, `os.environ[...]`) and CamelCase names are skipped.

Obviously fake values such as `sk-ant-FAKEFAKEFAKE…` have too little entropy and are treated as placeholders. Use random-looking text if you test it.

Silence a line with a `secret-guard:ignore` comment (or `secret-guard:ignore-next-line` above it). For files and values, add a `.secret-guardignore`: a path glob per line, `regex:<pattern>`, or `sha256:<hex prefix>` (so the allowlist never holds the secret).

## How it works

1. **Find.** Prefix rules first (most specific wins), then the AWS pair check, then key-name assignments, then sentences. Pointers it already wrote are skipped, so a second run changes nothing.
2. **Store.** Each distinct value goes into the vault under an account name like `anthropic-key-1`. The same value seen twice is one entry (matched by a salted HMAC kept in the index, never the value).
3. **Verify.** The value is read back and compared. If the vault refuses, truncates or differs, the half-written entry is removed and the file is left untouched.
4. **Rewrite.** The file is replaced atomically, keeping its permissions and line endings. A `.bak` is kept only with `--backup`.

Vaults, picked automatically (override with `--vault`):

| Vault | How the value is passed | Status |
|---|---|---|
| macOS Keychain | `security -i` on **stdin**, never on the command line | Tested on macOS (real run above) |
| Linux libsecret | `secret-tool store` on **stdin** | Written to spec, not tested here |
| 1Password (`op`, signed in) | item JSON on **stdin** | Written to spec, not tested here |
| Encrypted file | scrypt + Fernet, needs `pip install cryptography` and `SECRET_GUARD_PASSPHRASE` | Tested (unit tests, `cryptography` installed) |

Environment: `SECRET_GUARD_HOME` (state folder), `SECRET_GUARD_SERVICE` (namespace, default `secret-guard`), `SECRET_GUARD_OP_VAULT` (1Password vault), `SECRET_GUARD_PASSPHRASE` (encrypted file).

If none is available it refuses with a clear message and stores nothing. It never writes a secret to disk in plain text. The index lives in `~/.config/secret-guard/` (`$SECRET_GUARD_HOME` to change it) and holds account names and fingerprints only.

Multi-line values and anything non-ASCII are stored base64 encoded (`b64:`), or compressed (`z64:`) when that is shorter. A 4096-bit RSA key needs that to fit through macOS `security -i`, which silently cuts a line near 4000 characters; the read-back check caught this during the real run.

## Privacy

Everything runs on your machine. No network calls, no telemetry, no analytics. Scan and dry-run output shows the first characters and the length of a value, never the value. Only `get` prints one, and only to a pipe with `--for-pipe`, or to a terminal with `--show`. An agent should never be given a secret: use `set` yourself, and rotate any secret you ever pasted into a chat.

## Limits

- Pattern-based: it will miss secrets with no known prefix and no secret-sounding name next to them (a bare random string in a sentence), and it can flag a rare non-secret. Treat `scan` as a safety net, not a guarantee. Run it, then rotate anything that was ever pushed or pasted into a chat.
- It does not rewrite git history. A secret already committed needs a history rewrite and a rotation.
- Do not run `redact --apply` on live config a program parses (`.env`, YAML); the pointer would break it. Use it on memory, notes, logs and docs, and move config values to environment variables.
- Files over 2 MB, binary files, symlinks and `.git`, `node_modules`, `venv` folders are skipped.
- The Keychain backend cannot store a single value over about 3,900 characters; it says so and leaves the file alone (use `--vault file`).
- A `--backup` file keeps the plain text. Delete it once you have checked the result.
- Windows is best effort: use `--vault 1password` or `--vault file`.
- No file locking: do not run two `--apply` runs on the same file at once.

## Tests

```
python3 -m pytest -q
```

Offline, about a second. Needs `pip install pytest` (and `cryptography` for the encrypted-file test). The Keychain tests use a fake `security` command, so they never touch your real Keychain and run on any OS. Detectors (positives and must-not-flag), idempotency, pointer format, dry run changes nothing, the read-back guard, hook install and a real blocked commit, all against an in-memory fake vault. The encrypted-file test runs when `cryptography` is installed.

MIT licensed.

Made by iStep (https://istep.dev). Free, MIT.
