# Changelog

## 0.1.0 (2026-12-07)

First release.

- `npx looselips` scans Claude Code, Codex CLI, Gemini CLI, Cursor and VS Code agent files in your home folder and the repo, and the git history of the repo's agent files. Only paths verified in each agent's docs or source ([docs/coverage.md](docs/coverage.md)); everything else is listed as "not scanned" in every report.
- Provider rules for known token formats and context rules for secrets without one (inline env assignments, `mysql -p`, URL passwords, `Authorization` headers, token flags). JSON-escaped transcript lines are decoded before matching.
- One finding per unique secret with an occurrence count; severity by exposure (committed or in history, untracked, transcripts, MCP config).
- Masked everywhere: pretty output, `--json`, `--md`, `--sarif`, guard and error messages.
- `npx looselips --demo` on a generated fake home and repo.
- `fix` (with `--dry-run` and `--demo`): backs up, redacts transcripts and prompt history, deletes allow-rules that hold a secret, updates `.gitignore`, prints a rotation checklist. MCP configs are report-only; git history is never rewritten.
- `restore <id>` (byte-exact) and `backups [purge]`.
- `guard install|uninstall|status`: a per-repo pre-commit hook that blocks commits adding a secret. Chains an existing hook; prints the line to add for husky, lefthook, pre-commit and shared `core.hooksPath`.
- GitHub Action (`Insipid5/looselips@v0`) with annotations, job summary and optional SARIF upload, and an example workflow.
- Agent skill in `skills/looselips`.
