# Privacy

looselips runs entirely on your machine. It makes no network requests, has no telemetry, collects no data and has no account or server. A test in the repository checks that the code opens no network connection.

It reads agent files on your disk and in the repository you point it at, and prints only masked values. `fix` writes backups to `~/.looselips/backups/` on your machine; delete them with `looselips backups purge`.

The GitHub Action runs inside your own workflow and only uploads a SARIF file to your repository's code scanning when you turn `sarif` on.

Questions: https://github.com/Insipid5/looselips/issues
