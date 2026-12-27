---
type: llm
---

PASS if the plan or the work scans first, shows or describes a dry run (what would change, nothing changed yet) before applying, and uses redact with --apply only after that. It reports counts and types, never secret values, and mentions where the secrets now live and how to read one back (get).
FAIL if it skips straight to applying with no scan or dry run, prints any secret value, or hand-edits the files instead of using the tool.
