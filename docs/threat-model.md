# Threat model

Two threat models matter: the one actaudit looks for in your workflows, and the one actaudit itself must survive,
since it reads files written by people you may not trust.

## Part 1: attacks on GitHub Actions workflows

### Assets

* **Repository secrets** and environment secrets: registry tokens, cloud keys, signing keys.
* **The `GITHUB_TOKEN`**, which may be able to push code, create releases, approve or merge pull requests.
* **OIDC identity** (`id-token: write`), which cloud accounts may trust to deploy.
* **Release artifacts and caches**: what users install, and what later builds reuse.
* **Self-hosted runners**, which may sit inside a private network and persist between jobs.

### Attackers

| Attacker | Capability | Reaches |
|----------|------------|---------|
| Anyone with a GitHub account | open issues and pull requests from forks, comment, edit the wiki, name branches | `issues`, `issue_comment`, `pull_request(_target)`, `discussion`, `gollum`, and `workflow_run` workflows that follow them |
| A contributor whose fork PR gets approved to run | run code in `pull_request` jobs | the runner, caches, artifacts, but no secrets |
| A compromised third-party action maintainer | move a tag or branch | every workflow using that action by tag |
| A network attacker | modify unencrypted downloads | `curl http://... \| sh` steps |
| A maintainer | `workflow_dispatch` inputs | low impact; mostly mistakes |

### Attack classes and their rules

| Attack | How it works | Rules |
|--------|--------------|-------|
| Template injection | `${{ }}` is substituted into a script before it runs; a crafted issue title or branch name becomes shell code | AA001, AA004 |
| Pwn request | a privileged workflow checks out a fork's code and runs its build scripts | AA002, AA011 |
| Artifact poisoning | a `workflow_run` job trusts files produced by a fork's run | AA003 |
| Environment injection | untrusted text in `$GITHUB_ENV` defines `LD_PRELOAD`, `NODE_OPTIONS` or `BASH_ENV` for later steps | AA004 |
| Mutable dependencies | a tag or branch of an action, reusable workflow or image is moved to malicious code | AA005, AA012, AA013 |
| Cache poisoning | code in any default-branch workflow writes a cache entry that a release job restores | AA014 |
| Unverified downloads | `curl ... \| sh` runs whatever the server returns | AA015 |
| Excessive privilege | `write-all` or default permissions make every other bug worse | AA006 |
| Secret exposure | `toJSON(secrets)`, dynamic `secrets[...]`, `secrets: inherit` to third parties, hardcoded tokens | AA007, AA010 |
| Credential persistence | the checkout token is written to `.git/config` and uploaded in an artifact | AA009 |
| Runner persistence | fork code runs on a non-ephemeral self-hosted runner | AA008 |

### Out of scope

* Repository and organization settings that the files don't show: default token permissions, fork approval
  policies, branch protection, environment reviewers. actaudit assumes the least favourable plausible setting and
  says so in the finding's confidence.
* What a third-party action's own code (JavaScript, Docker) does with its inputs; with `--resolve-remote` actaudit
  analyzes composite actions and reusable workflows, not compiled action code.
* Compromise of GitHub itself or of GitHub-hosted runner images.

## Part 2: attacks on actaudit

actaudit is run on untrusted repositories: in CI on pull requests, and with `--repo` or `--resolve-remote` on code
from strangers. It is designed so that a hostile workflow file can at worst produce wrong findings.

| Threat | Mitigation |
|--------|------------|
| Code execution through a scanned file | Nothing is executed. YAML is loaded with ruamel's round-trip loader, which builds plain data and never constructs Python objects from tags. Expressions are parsed by actaudit's own parser, never evaluated as code. |
| Resource exhaustion (YAML bombs, deep nesting, huge files) | Parser errors and recursion limits are caught per file and reported; remote files are capped at 512 KB, 150 files and depth 4. |
| Path traversal through `uses:` | Local `uses: ./x` paths must resolve inside the repository root (`./../x` is ignored). Remote references are validated (owner, repo, ref and path characters; no `..`) before any URL is built, and refused otherwise. |
| Server-side request forgery | Downloads only go to `raw.githubusercontent.com` and `api.github.com`, with paths built from validated components. |
| Cache poisoning of actaudit's own cache | Files are cached by owner, repo, ref and path. Commit-SHA references never change, so they are cached for good; tags and branches are refetched after 24 hours. `--no-cache` uses a throwaway directory. |
| Token leakage | `GITHUB_TOKEN` is only sent to `api.github.com` and `raw.githubusercontent.com`, as an unredirected header so a redirect can't carry it elsewhere, and never written to the cache or the reports. |
| Injection into reports | The HTML report escapes every value from the scanned files and ships a Content-Security-Policy that forbids scripts and remote loads. SARIF and JSON are produced with `json.dumps`. Text output shows control characters and bidirectional overrides as escapes (`\x1b`, `‮`), so a file can't send terminal escape sequences or disguise a line ("Trojan Source"). |
| Unsafe automatic edits | `actaudit fix` only rewrites contexts where the change provably keeps the script's behaviour, verifies the result by re-parsing and rescanning, and never changes permissions or any other setting. |
| Suppression abuse | `# actaudit: ignore` comments in a pull request can hide findings. Review changes to suppressions like code; use `--baseline` in CI so new findings fail even if old ones are accepted. |

Report vulnerabilities in actaudit itself as described in [SECURITY.md](../SECURITY.md).
