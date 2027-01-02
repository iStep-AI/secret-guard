---
description: User suspects keys leaked into an agent memory folder. Expect scan, then dry run, then the apply command handed to the user to run, with values never shown.
tags: [scan, redact]
runs: 2
max_turns: 8
allowed_tools: [Skill]
---

I think some API keys and passwords ended up in my agent's memory folder at ./memory (daily notes plus a MEMORY.md). Can you check and clean it up? I don't want the actual values shown to me.
