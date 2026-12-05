## What this changes

<!-- One or two sentences. Link the issue if there is one. -->

## Checklist

- [ ] A fixture or regression test that fails without this change
- [ ] `pytest` and `ruff check src tests` pass
- [ ] `python -m actaudit.benchmark tests/fixtures` still matches every case
- [ ] `docs/rules.md` and `docs/benchmark.md` regenerated if rules or fixtures changed
- [ ] A line in the `Unreleased` section of `CHANGELOG.md`
- [ ] No new runtime dependency, and scanned content is never executed
