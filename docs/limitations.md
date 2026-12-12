# Limitations

actaudit is a static analyzer: it reasons about what workflow files allow, without running them. These are the
things it can't see or decides conservatively. Knowing them is part of using the results well.

## What it can't see

* **Repository and organization settings.** Default `GITHUB_TOKEN` permissions, whether fork pull requests need
  approval to run, branch protection, required reviewers on environments, and which secrets exist. When a finding
  depends on one of these, its confidence is lowered and the reason says which setting matters.
* **Compiled action code.** Without `--resolve-remote`, third-party actions are opaque, apart from a built-in list of
  actions known to emit attacker-controlled text. With it, composite actions and reusable workflows are analyzed, but
  JavaScript and Docker actions are still black boxes.
* **Scripts in other files.** `run: ./scripts/deploy.sh "$TITLE"` is safe at the workflow level; what `deploy.sh`
  does with its argument is not analyzed.
* **Runtime values.** Matrix values computed by earlier jobs, `fromJSON()` of dynamic data, and expressions built at
  runtime are tracked as tainted or untainted as a whole, not by content.

## Where it approximates

* **Shell scripts** are matched with patterns, not a full shell parser. Writes to `$GITHUB_OUTPUT` and `$GITHUB_ENV`
  through unusual constructs (functions, `eval`, files written and later sourced) can be missed; when actaudit can't
  attribute a write, it assumes the whole script's input may reach every output and marks those findings as
  inferred, with lower confidence.
* **Gates** (`if:` conditions on labels, `author_association`, actor names) reduce severity only when they provably
  restrict who reaches the code. Label gates are kept as findings because anyone who can label can be tricked, and
  labels can be added after review.
* **Checkouts** of pull request code in privileged workflows are reported even if no later step obviously runs the
  code, at lower severity, because build tools, git hooks and caches can execute it implicitly. Whether a step "runs
  workspace code" is decided from its commands (`npm ci`, `make`, `./x.sh`, `source x`, `python x.py`): program
  lookups (`command -v node`), inline code (`node -e`), comments and files under `$RUNNER_TEMP` don't count. An AI
  agent step with shell access is not treated as running the checkout, although it may.
* **Artifact paths** count as outside the workspace when they are under `runner.temp`, absolute (`/tmp/x`) or start
  with `../`. A path such as `../<repository name>/x`, which leads back into the checkout, is not recognized.
* **Tags and branches** can't be told apart by name. Without `--verify-pins`, actaudit treats version-like names
  (`v4`, `v1.2.3`, `v1_5`) as tags, conventional branch names (`main`, `release/v1`, `v2.x`) as branches, and
  anything else as probably a branch, with medium confidence. With `--verify-pins` it asks the GitHub API.
* **Cache poisoning** (AA014) is reported for release jobs that restore caches; whether another default-branch
  workflow can actually be exploited is checked only within the scanned files.

## Code scanning

* **Python** calls are followed within a file and across the repository's modules, through `import` and
  `from ... import` (relative ones included), to functions and to class methods called on the class. Calls
  through an instance (`dao = UserDAO(); dao.create(...)`), through a name two modules share, or more than five
  modules deep are not followed. A value that leaves through an attribute (`self.x`) or a container shared
  between functions is treated as unknown (rated low), not as tainted. Branches merge pessimistically, so a
  variable reassigned to a constant on one path stays tainted.
* **Parameters** count as attacker input only for web framework routes (recognised by their decorators) and
  when a caller actaudit can follow passes tainted data; library functions called from elsewhere are rated low.
* **Command-line input** (arguments, stdin, `input()`) is rated low: whoever runs a tool can usually run
  commands already. It matters when something less trusted runs the tool, which actaudit sees only for
  workflows (then it is critical).
  Environment variables are treated as configuration unless a workflow fills them with an outsider's input.
* **Other languages** (JavaScript, Go, Java, Ruby, ...) are checked for secrets only.
* **Secrets** are found by format and by the setting's name; a credential with no recognisable format, stored
  under an unremarkable name, is missed. Values that look like placeholders (`changeme`, `your-token`, runs
  such as `abcd` or `1234`) are skipped.
* **Scripts run by workflows** are recognised in common forms (`python x.py`, `bash x.sh`, `./x.sh`); scripts
  started through `make`, package-manager scripts or other tools are not followed.

## Scope limits of the fixer

`actaudit fix` only rewrites template injections in `run:` scripts whose shell it can determine (bash, sh, pwsh),
and only where the rewrite keeps the script's behaviour: inside double-quoted strings, unquoted heredocs and
comments. Unquoted and single-quoted uses, arithmetic, backticks, quoted heredocs, `actions/github-script` code and
flow-style YAML are listed with a suggestion instead. It never changes permissions, triggers or anything else.

## The score

The optional score counts only what actaudit detects, weighted by severity and confidence. A repository with a high
score can still be vulnerable through anything listed above. Use it to track progress, not to certify security.

## Network features

`--repo`, `--resolve-remote` and `--verify-pins` are read-only, but they depend on GitHub's API: unauthenticated
requests are limited to 60 an hour, and when a limit is hit, actaudit warns and analyzes what it has instead of
failing. `--verify-pins` confirms that a tag *currently* points at the pinned commit; it can't detect a tag that was
moved and moved back.
