# Security policy

## Reporting a vulnerability in actaudit

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/steckh/actaudit/security/advisories/new), not in a public
issue. Include the version, a minimal workflow or command that reproduces the problem, and what an attacker gains.

You can expect an acknowledgement within 7 days and an assessment within 14. Fixes are released as soon as they
are ready, with a GitHub security advisory and credit to the reporter unless you prefer otherwise.

### In scope

actaudit reads files written by people you may not trust, so these are vulnerabilities:

* anything that makes actaudit execute code, read or write files outside the scanned directory or its cache, or
  send data anywhere other than GitHub's API when `--repo`, `--resolve-remote` or `--verify-pins` is used;
* leaking `GITHUB_TOKEN` or other environment data into reports, caches or requests;
* script or markup injection into the HTML report, or terminal escape sequences reaching text output;
* `actaudit fix` writing a change that alters a workflow's behaviour beyond the documented rewrite;
* crashes or hangs caused by a crafted file that a scan can't recover from.

### Not vulnerabilities

* Missed detections and false positives. These are bugs: please open an issue with the "false positive" or "missed
  detection" template so they become regression tests.
* Findings in the deliberately vulnerable [`lab/vulnerable-repo`](lab/vulnerable-repo) and
  [`tests/fixtures/vulnerable`](tests/fixtures/vulnerable).

The [threat model](docs/threat-model.md) describes what actaudit defends against and how.

## Supported versions

Security fixes go into the latest release. Pin the action to a release commit SHA and let Dependabot keep it current.

## Reporting vulnerabilities that actaudit finds in other projects

If actaudit finds an exploitable workflow in someone else's repository, report it privately through that project's
security policy (`SECURITY.md` or GitHub private vulnerability reporting). Don't open a public issue, don't test the
vulnerability against the live repository, and give the maintainers reasonable time to fix it before discussing it
publicly.
