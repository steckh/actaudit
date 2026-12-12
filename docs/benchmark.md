# Accuracy benchmark

actaudit is scored against a corpus of annotated workflows in [`tests/fixtures`](../tests/fixtures):

* **`vulnerable/`**: one or more real vulnerability patterns per rule, including flows across steps, jobs, local
  reusable workflows and composite actions.
* **`safe/`**: workflows that follow the recommended patterns and must produce no findings at all.
* **`edge-cases/`**: parsing and semantics corner cases (`}}` inside strings, case-insensitive contexts,
  `['index']` syntax, YAML anchors, heredocs, env shadowing, dormant sources, callers with different triggers).

Each fixture states in comments exactly what must be reported, down to the line and severity
(`# expect: AA001/critical`). A finding nobody expected is a false positive, an expectation nobody reported is a
false negative, the right rule at the wrong severity is a severity error, and a scored rule that stays silent on a
file with no expectations for it is a true negative. The test suite fails on any mismatch, so this table is always
exact for the current code.

Reproduce it with:

```bash
python -m actaudit.benchmark tests/fixtures -v
python -m actaudit.benchmark tests/fixtures --write docs/benchmark.md   # refresh this page
```

## Results on the fixture corpus

<!-- benchmark:start -->
86 fixture cases (9 code, 13 edge-cases, 20 safe, 44 vulnerable); 86 match their annotations exactly.

| Rule | True pos. | False pos. | False neg. | True neg. | Wrong severity | Precision | Recall |
|------|----------:|-----------:|-----------:|----------:|---------------:|----------:|-------:|
| AA001 `template-injection` | 38 | 0 | 0 | 61 | 0 | 100% | 100% |
| AA002 `untrusted-checkout` | 8 | 0 | 0 | 49 | 0 | 100% | 100% |
| AA003 `artifact-poisoning` | 6 | 0 | 0 | 48 | 0 | 100% | 100% |
| AA004 `env-injection` | 5 | 0 | 0 | 49 | 0 | 100% | 100% |
| AA005 `unpinned-uses` | 13 | 0 | 0 | 48 | 0 | 100% | 100% |
| AA006 `excessive-permissions` | 2 | 0 | 0 | 49 | 0 | 100% | 100% |
| AA007 `secrets-exposure` | 3 | 0 | 0 | 49 | 0 | 100% | 100% |
| AA008 `self-hosted-runner` | 1 | 0 | 0 | 49 | 0 | 100% | 100% |
| AA009 `credential-persistence` | 1 | 0 | 0 | 49 | 0 | 100% | 100% |
| AA010 `hardcoded-secret` | 2 | 0 | 0 | 49 | 0 | 100% | 100% |
| AA011 `spoofable-bot-check` | 1 | 0 | 0 | 49 | 0 | 100% | 100% |
| AA014 `cache-poisoning` | 4 | 0 | 0 | 49 | 0 | 100% | 100% |
| AA015 `remote-script-execution` | 4 | 0 | 0 | 49 | 0 | 100% | 100% |
| AA101 `secret-in-code` | 8 | 0 | 0 | 44 | 0 | 100% | 100% |
| AA110 `python-command-injection` | 9 | 0 | 0 | 44 | 0 | 100% | 100% |
| AA111 `python-code-injection` | 3 | 0 | 0 | 47 | 0 | 100% | 100% |
| AA112 `python-sql-injection` | 4 | 0 | 0 | 46 | 0 | 100% | 100% |
| AA113 `python-unsafe-deserialization` | 5 | 0 | 0 | 47 | 0 | 100% | 100% |
| AA114 `python-tls-verification-off` | 2 | 0 | 0 | 48 | 0 | 100% | 100% |
| AA120 `shell-remote-script` | 2 | 0 | 0 | 48 | 0 | 100% | 100% |
| AA121 `shell-eval-injection` | 5 | 0 | 0 | 46 | 0 | 100% | 100% |
| AA122 `shell-insecure-download` | 2 | 0 | 0 | 48 | 0 | 100% | 100% |
| AA130 `dockerfile-runs-as-root` | 2 | 0 | 0 | 47 | 0 | 100% | 100% |
| AA131 `dockerfile-remote-script` | 2 | 0 | 0 | 48 | 0 | 100% | 100% |
| AA132 `dockerfile-unpinned-image` | 1 | 0 | 0 | 48 | 0 | 100% | 100% |
| AA133 `dockerfile-secret-in-build` | 3 | 0 | 0 | 48 | 0 | 100% | 100% |
| **All rules** | **136** | **0** | **0** | **1256** | **0** | **100%** | **100%** |
<!-- benchmark:end -->

These fixtures were written alongside the rules, so a perfect score here shows the rules do what they are
designed to do; it doesn't show how they fare on code written by others. That is what the
[real-world validation](research/real-world-validation.md) is for.
