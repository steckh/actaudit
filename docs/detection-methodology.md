# Detection methodology

How actaudit decides that something is a vulnerability, how sure it is, and how that is measured.

## 1. Sources: what an attacker controls

`taint.py` lists every context field that someone outside the repository can set, and the events that fill it:

| Source | Set by | Filled by |
|--------|--------|-----------|
| `github.event.issue.title`, `.body` | anyone who opens an issue | `issues`, `issue_comment` |
| `github.event.comment.body` | anyone who comments | `issue_comment`, review comments, discussions |
| `github.head_ref`, `github.event.pull_request.head.ref`, `.title`, `.body` | the author of a pull request, including from a fork | `pull_request`, `pull_request_target` |
| `github.event.workflow_run.head_branch`, `.display_title`, head commit | whoever triggered the upstream run | `workflow_run` |
| `github.event.head_commit.message`, `commits[*].author.*` | anyone whose commit is pushed | `push` |
| `github.event.pages[*].page_name` | anyone who can edit the wiki | `gollum` |
| `inputs.*` of `workflow_dispatch` | someone with write access | `workflow_dispatch` (low) |

Fields that look user-controlled but aren't (numbers, SHAs, `github.repository`, `github.actor` for most events) are
deliberately absent. Booleans and comparisons can't carry text: `contains(...)`, `==` and `!x` are untainted even
when their operands are tainted, while `format()`, `join()`, `toJSON()` and `a || b` pass text through.

## 2. Propagation

The analysis follows data through `env:` at workflow, job and step level, `$GITHUB_ENV` writes, step outputs
(including `actions/github-script` results and actions known to echo untrusted text, such as changed-file lists), job
outputs and `needs`, `strategy.matrix`, and inputs and outputs of local and (with `--resolve-remote`) remote
reusable workflows and composite actions. Shadowing is respected: a step-level `env:` that redefines a variable
hides the tainted workflow-level value.

## 3. Sinks

| Sink | Rule |
|------|------|
| `${{ }}` pasted into a `run:` script or `actions/github-script` code | AA001 |
| A checkout of pull request code followed by anything that executes it, in a privileged workflow | AA002 |
| Artifacts from an untrusted run unpacked into the workspace | AA003 |
| Untrusted data written to `$GITHUB_ENV` / `$GITHUB_PATH`, or into `LD_PRELOAD`, `NODE_OPTIONS`, `BASH_ENV`, ... | AA004 |
| A release job restoring a cache that other default-branch workflows can write | AA014 |

Configuration rules (AA005-AA013, AA015) check settings rather than flows: pins, permissions, secrets handling,
runners, credential persistence, bot checks, dependency chains, pin comments and download-and-execute commands.

## 4. Severity

Severity is computed from the triggers that can reach the sink, not from the pattern alone:

* **critical**: anyone can trigger it and the job runs with secrets and a token that can write (`issues`,
  `issue_comment`, `pull_request_target`, `workflow_run`, `discussion*`, `gollum`);
* **high**: the attacker needs a little more (a commit message on a pushed branch), or the impact is limited;
* **medium**: fork pull requests, which run without secrets and with a read-only token; the attacker still runs
  code on the runner and can poison caches or artifacts;
* **low**: only people with write access can set the value (`workflow_dispatch` inputs);
* **info**: no trigger in this file fills the source (a dormant pattern), or first-party pins on tags.

Gates such as label checks, `author_association` and `if: github.event.pull_request.head.repo.full_name ==
github.repository` lower severity or suppress the finding only when they provably restrict who can reach the sink.
When a gate depends on settings that the file can't show (protected environments, required reviewers), the finding
stays and its confidence is lowered.

## 5. Confidence and category

* **High confidence:** every hop follows from the workflow's structure.
* **Medium:** a hop depends on a heuristic (for example a shell write to `$GITHUB_OUTPUT` that the patterns can't
  parse precisely), on a checkout whose later execution is likely but not certain, or on settings outside the file.
* **Low:** the flow is plausible but weak, for example a value that only maintainers can set.

Findings are classed as **data-flow** (high confidence, at least medium severity), **potential data-flow**,
**configuration** or **informational**, so a reviewer can start with confirmed flows.

## 6. Measuring accuracy

`tests/fixtures/` holds 71 annotated cases in three groups:

* `vulnerable/`: each case contains a real vulnerability pattern, annotated with the expected rule and severity
  (`# expect: AA001/critical`, or `# expect-line: 14 AA001/critical` for a specific line);
* `safe/`: look-alike patterns that are not vulnerable (environment indirection, typed inputs, same-repository
  guards, checkouts of the base branch, ...). Any finding there is a false positive;
* `edge-cases/`: parser and analysis corner cases (braces inside string literals, YAML anchors, heredocs, folded
  scalars, case-insensitive contexts, index syntax, env shadowing, per-caller context).

`python -m actaudit.benchmark tests/fixtures` scans every case, matches findings to annotations and reports true
positives, false positives, false negatives, true negatives and wrong severities per rule, with precision and
recall. The table in [benchmark.md](benchmark.md) is regenerated from it, and a test fails if it is out of date.

Two rules for the corpus keep it honest:

1. **Every bug becomes a fixture or regression test.** When a false positive or a missed flow turns up in a real
   repository, the minimal reproduction is added before the fix (`tests/test_regressions.py`).
2. **Fixtures describe behaviour, not implementation.** A case states what a careful human reviewer would conclude,
   so the corpus can't be satisfied by tuning a pattern to it.

A perfect score on the corpus means the analyzer handles every pattern in it; it does not mean it finds every
vulnerability in the wild. [Limitations](limitations.md) lists what is out of reach, and
[real-world validation](research/real-world-validation.md) shows results on real projects.
