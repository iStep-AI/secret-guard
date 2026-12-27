# Privacy and security

- Secret Guard runs on your machine. It makes no network calls and has no telemetry.
- Scan and dry-run output shows the first characters and the length of a value, never the value. Only `get` prints one, and only to a pipe unless you pass `--show`.
- Values go into your OS secret store, never to disk in plain text. The index holds account names and salted fingerprints only.
- It is pattern-based. Treat it as a safety net, not a guarantee, and rotate any secret that was ever pushed or pasted into a chat.
- Found a security problem? Use "Report a vulnerability" on the Security tab of this repo (private) instead of opening a public issue.
