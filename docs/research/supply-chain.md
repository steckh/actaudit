# Supply-chain risks in GitHub Actions

Every `uses:` line runs someone else's code with your workflow's privileges. This note covers how that trust can be
abused and how actaudit's supply-chain rules (AA005, AA012-AA015) model it.

## Mutable references

`uses: owner/action@v4` resolves the tag at run time. Whoever controls the action, or steals a maintainer's
credentials, can point `v4` at new code, and every workflow using it runs that code on its next build.

In March 2025 this happened to **tj-actions/changed-files** ([CVE-2025-30066](https://www.cve.org/CVERecord?id=CVE-2025-30066)):
its version tags were repointed to a commit that printed CI secrets into build logs, which are public for public
repositories. The investigation traced it to an earlier compromise of **reviewdog/action-setup**
([CVE-2025-30154](https://www.cve.org/CVERecord?id=CVE-2025-30154)), whose `v1` tag was moved the same way and which
tj-actions depended on indirectly.

The lessons map to rules:

* **Pin to a full commit SHA** ([AA005](../rules.md#aa005-unpinned-uses)). A SHA can't be moved. actaudit rates
  third-party branches high, third-party tags medium and GitHub's own actions informational, and flags actions with
  known incidents. Container images in `container:` and `services:` are checked too: an image tag is mutable in the
  same way, a `@sha256:` digest is not.
* **Pinning your own references is not enough** ([AA012](../rules.md#aa012-mutable-dependency-chain)). A
  SHA-pinned composite action can itself use `someone/setup@v1`; the tag inside is still mutable. With
  `--resolve-remote`, actaudit downloads the action and reusable-workflow files you use and reports chains that
  end in a mutable reference, showing the full chain.
* **The version comment can lie** ([AA013](../rules.md#aa013-pin-comment-mismatch)). `@<sha> # v4.2.0` is a
  convention Dependabot and Renovate maintain, but nothing checks it. A malicious pull request can swap the SHA for
  one from a fork network (an "impostor commit", reachable through the parent repository's object store) and keep
  a reassuring comment. With `--verify-pins`, actaudit asks the GitHub API which commit the named tag points at and
  reports mismatches and tags that don't exist.

## Caches

GitHub Actions caches are shared by branch scope: everything that runs on the default branch reads and writes the
same entries, and other branches fall back to them. Code running in any default-branch job can save entries, even
in a workflow that never uses a cache action. If an outsider can run code in *one* such workflow, they can plant a
poisoned dependency cache that a release job later restores and ships
([Adnan Khan's research](https://adnanthekhan.com/2024/05/06/the-monsters-in-your-build-cache-github-actions-cache-poisoning/)).

The December 2024 compromise of the **ultralytics** Python package shows the consequence. According to
[PyPI's analysis](https://blog.pypi.org/posts/2024-12-11-ultralytics-attack-analysis/), the first malicious
releases (8.3.41 and 8.3.42) were published through the project's own GitHub Actions workflow, with Trusted
Publishing, and the attack targeted the GitHub Actions cache used during the build. Provenance attested
faithfully that the release came from the project's workflow; the workflow had been subverted.

[AA014](../rules.md#aa014-cache-poisoning) reports release and publishing jobs (package registries, container
pushes, GitHub releases, attestations, `release` and tag triggers, `id-token: write`) that restore a cache,
including actions that cache by default such as `setup-go`. On its own that is a medium configuration finding.
When the same scan finds a way for outsiders to run code on the default branch (a critical AA001 or AA002), the
scanner raises it to high and shows the whole chain.

## Downloads at run time

`curl -sSL https://example.com/install.sh | bash` runs whatever the server returns at that moment, with the job's
secrets. Over plain HTTP anyone on the network path can replace it. [AA015](../rules.md#aa015-remote-script-execution)
reports downloads piped into a shell or interpreter, `bash <(curl ...)` and `eval "$(curl ...)"`, at low severity,
or high over HTTP. The fix is the same as for actions: pin a version and verify a checksum before running it.

## Recommendations

1. Pin actions, reusable workflows and images to SHAs or digests; let Dependabot or Renovate update them.
2. Run `actaudit --resolve-remote --verify-pins` periodically to check what your pins pull in.
3. Build releases from a clean state: no caches in release jobs.
4. Close every way for outsiders to run code on the default branch; that is what turns caches into an attack path.
5. Give each job the least `permissions:` it needs; publish with OIDC trusted publishing rather than stored tokens.
