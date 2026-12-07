# looselips plugin

Your AI agents talk. looselips finds what they leaked.

This plugin adds one skill, `looselips`, that lets Claude check which secrets your coding agents (Claude Code, Codex CLI, Gemini CLI, Cursor, VS Code) saved to transcripts, prompt history, allow-rules, MCP configs and git history, and report them masked with what to rotate first. Claude never opens the reported files, never prints a secret, and asks before changing anything.

Install in Claude Code:

```
/plugin install looselips --marketplace insipid5/looselips
```

The skill uses the looselips CLI. Install it once with `npm i -g looselips`. Everything runs locally; see [PRIVACY.md](https://github.com/Insipid5/looselips/blob/main/PRIVACY.md).

Docs and source: https://github.com/Insipid5/looselips
