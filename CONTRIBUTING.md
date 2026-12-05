# Contributing

Thanks for helping. The most valuable contributions are **real-world false positives and missed detections**: each
one becomes a test case, and the analyzer gets more accurate for everyone.

## Setup

```bash
git clone https://github.com/steckh/actaudit && cd actaudit
python -m venv .venv && . .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest && ruff check src tests
```

## Reporting a false positive or a missed detection

Open an issue with the matching template and include the smallest workflow that shows the problem, the finding (or
the finding you expected), and why you think it is wrong. Remove anything sensitive. If the workflow belongs to
someone else and contains a real vulnerability, report it to them privately first (see [SECURITY.md](SECURITY.md)).

## Making a change

1. **Start with a test.** Add a fixture under `tests/fixtures/` (see below) or a test in `tests/test_regressions.py`
   that fails before your change. Every bug fix needs one.
2. Keep changes focused, and keep the one runtime dependency (`ruamel.yaml`).
3. Run the checks:

   ```bash
   pytest
   ruff check src tests
   python -m actaudit.benchmark tests/fixtures              # must stay at 100% matched
   actaudit rules --markdown > docs/rules.md                 # when rule metadata changes
   python -m actaudit.benchmark tests/fixtures --write docs/benchmark.md
   ```

4. Add a line to the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md).

## Fixtures

Each `.yml` file (or directory, for cases that span several files) under `tests/fixtures/` is one case:

* `vulnerable/`: contains a vulnerability; annotate each expected finding;
* `safe/`: looks risky but isn't; any finding there is a false positive;
* `edge-cases/`: parser and analysis corner cases.

Annotations are comments:

```yaml
# expect: AA001/critical                 a finding of this rule and severity somewhere in the file
# expect-line: 14 AA001/critical         ...on line 14
# rules: AA001, AA004                    only score these rules for this case
```

A case passes only if the findings match the annotations exactly: nothing missing, nothing extra, the right
severity. The benchmark reports precision and recall per rule.

## Adding a rule

1. Create `src/actaudit/rules/<name>.py` with a `Rule` subclass and complete `RuleInfo`: id, name, title,
   severity, summary, hint, description, remediation and references (check that every link works).
2. Register it in `src/actaudit/rules/__init__.py`.
3. Add vulnerable and safe fixtures, an example in `lab/vulnerable-repo` with the fix in `lab/fixed-repo`, and
   regenerate `docs/rules.md`.
4. Prefer lower confidence over noise: if the rule can't tell a safe pattern from a dangerous one, say so in
   `confidence_reason`.

## Principles

* Accuracy over the number of rules.
* Never execute scanned content; treat every file as hostile.
* Network access stays optional, read-only and documented.
* Every finding must explain where the data comes from, how it flows, who can trigger it and how to fix it.
