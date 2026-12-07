# Security

looselips reads files that hold secrets, runs `git` in repositories you point it at, and with `fix` rewrites files and keeps backups of the originals. Please report privately, not in a public issue, if you find a way to make it:

- print, log or write a secret unmasked (terminal, `--json`, `--md`, `--sarif`, guard output, error messages);
- make a network connection;
- write outside the files `fix` lists, follow a symlink out of an agent folder, or corrupt a file it redacts;
- restore a backup to a path that was not in the backup's manifest, or read the backups folder from another user;
- run code from a scanned repository (hooks, git config, crafted file names or terminal escape sequences);
- miss a secret in a location that [docs/coverage.md](docs/coverage.md) says is scanned.

Use GitHub's private vulnerability reporting: **Security** tab of this repository, then **Report a vulnerability**. I'll reply within a week.

Please include the looselips version (`npx looselips --version`), your OS, Node and git versions, and steps to reproduce. **Never send a real secret**, not even a revoked one: use a made-up value of the same shape, and paste looselips output only in its masked form.
