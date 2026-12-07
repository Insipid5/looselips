# Contributing

Thanks for helping agents keep their mouths shut.

- `npm test` runs everything (Node's built-in test runner, nothing to install). You need Node 18 or newer and git.
- `node bin/looselips.js --demo` shows your change on the generated demo. `test/snapshots/demo.txt` is its byte-stable output; if you change the report on purpose, regenerate it with `UPDATE_SNAPSHOTS=1 node --test test/cli.test.js` and review the diff.
- Zero dependencies and no network, on purpose. `test/network.test.js` fails if `src/` imports a network module, or `child_process` outside `src/git.js`.
- Everything that comes from a scanned file or repo (paths, matched text, commit subjects) goes through `sanitize()` from `src/text.js` before it is printed.

## Never commit a token-shaped string

Not in tests, fixtures, docs or issues, not even a fake one. GitHub push protection blocks pushes that contain them (on this repo and on every fork), and other scanners would flag the repo. `test/network.test.js` scans every `.js`, `.json`, `.md`, `.yml` and `.toml` file in the repo and fails on anything a provider rule matches.

Fakes are built at runtime by `makeFaker(seed)` in `src/fake.js`. It joins the prefix from parts (`j('gh', 'p_', ...)`) so the source never contains the whole prefix next to a body.

## Adding a rule

1. **The rule.** A known token format goes in `PROVIDER_RULES` in `src/rules.js` with `prov(id, title, provider, regex, prefix)`. Keep the regex linear-time (no nested quantifiers) and anchored with the same `NB` / `NA` boundaries as its neighbours. A secret without a format (a new kind of assignment, flag or header) is a context rule in `src/detect.js` and goes through `passesGate()`.
2. **A faker.** Add a maker to `makeFaker` in `src/fake.js` that builds the token from split parts, for example `myvendor: () => j('mv', '_live_', pick(ALNUM, 32))`.
3. **Corpus lines.** In `test/corpus.js`, add positives where it must be found (a shell export, inside a JSON-escaped transcript line, an MCP `env` value) and hard negatives where it must not (documentation samples, placeholders, `${VAR}` references, the prefix in prose). `npm test` prints precision and recall and fails below 0.97 / 0.95.
4. **Rotation.** If the provider has an official page for revoking a key, add it to `ROTATE` in `src/rotate.js` and to the "Rotation links" table in `docs/coverage.md`. Official pages only.
5. Masking needs no work: every rule goes through `mask()`, a property test checks that no 8-character piece of any corpus secret survives masking or snippets, and the CLI tests check that the demo's pretty, `--json`, `--md` and `--sarif` output contain no raw demo secret.

## Adding an agent or a path

Only paths you can link to in the agent's official docs or source repository. Add the row with the link and the date to `docs/coverage.md`, the source to `src/sources.js`, and a file in the fake home in `src/demo.js` or a test. A wrong path makes people think they are safe, so unverified paths stay on the "Not scanned" list.

## Reporting a false positive or negative

Use the issue template and paste only the masked output. Never paste the secret.
