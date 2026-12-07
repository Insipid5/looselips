---
name: False positive or missed secret
about: looselips flagged something that is not a secret, or missed one
labels: detection
---

> **Never paste the secret, or the file that holds it.** For a false positive, paste the masked finding. For a missed secret, describe its shape (for example "40 hex characters after `MYVENDOR_KEY=`") or replace it with a made-up value of the same shape. If it was real, rotate it first.

**False positive or missed secret?**

**The masked finding** (from the report, or the finding's entry in `--json` with `rule`, `title`, `masked`, `context`, `exposure`):

```
```

**Where it was:** which agent, which kind of file (transcript, allow-rule, MCP config ...), and the display path from the report (for example `~/.claude/projects/.../session.jsonl:12`):

**What it actually is** (for a false positive: a hash, a UUID, a placeholder, a public key ...):

**looselips version** (`npx looselips --version`):
