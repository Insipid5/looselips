## What and why

## Checklist

- [ ] `npm test` passes
- [ ] No token-shaped strings committed: test values come from `makeFaker` in `src/fake.js`
- [ ] Anything printed from a scanned file goes through `sanitize()` and every secret through `mask()`
- [ ] New paths or agents are linked to official docs in `docs/coverage.md`
- [ ] If the report changed on purpose: `test/snapshots/demo.txt` regenerated and reviewed
- [ ] `CHANGELOG.md` updated for user-visible changes
