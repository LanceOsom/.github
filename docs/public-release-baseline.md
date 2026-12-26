# Public release security baseline

GitHub does not automatically inherit rulesets, Dependabot configuration, or
workflow files across an individual account's repositories. A public
`.github` repository can supply community health defaults, not repository
security settings. Organization-wide configuration/rulesets are not the
personal-account solution.

**Controller integration:** after owner approval of a clean initial public
source and explicit repository visibility, run the pinned helper from this
shared repository in a trusted local operator checkout. Do not run an
unreviewed copy from the release candidate. Supply the approved canonical
repository name, numeric repository ID, exact current default-branch SHA,
known successful PR CI contexts, and expected CodeQL languages. These are
controller-owned inputs, never supplied by PR text or build artifacts.

1. Provision before the first release: `--plan` emits machine-readable JSON
   proposing only missing free native security settings. It never executes
   changes, enables paid products, or changes private/public visibility.
   Use the existing authenticated local repository-admin workflow for
   approved exact operations, re-read current identity/config before each
   mutation, inspect disabled rulesets before activation, and recheck the
   result. No broad PAT or administration credential is placed in Actions.
   A planned operation is not an approval or a ready-for-release result.
   Preserve any existing protection; reconcile rather than replace it.
   CodeQL default setup conversion is always held until the absence of an
   advanced configuration is established. A successful PR witness binds
   proposed CI checks to real job/check-run IDs before new rules are proposed.
2. Reusable candidate workflow builds, tests and attests the exact default
   branch candidate with read-only build permissions, minimal attestation
   permission, pinned source/signer and verified SHA256. Do not require a
   main-only distribution job as a PR status check. No auto-publish.
3. Before **every** draft-to-public publication, call `--check` (the default)
   on the actual artifact that will be attached. It requires GitHub's current
   repository security settings, an effective protected default branch
   (deletion, force push, PR and actual CI gates), exact successful required
   GitHub Actions check runs and push jobs, exact current CodeQL analysis for
   every configured and requested language, and cryptographic attestation
   verification against the trusted pinned signer workflow and source SHA/ref.
   Run once per artifact that requires provenance. Keep the existing release
   manifest/checksum checks and owner-approved version, tag, license, privacy,
   Windows smoke test and security triage. Publish only on separate owner
   approval. Attach all assets to the draft before publishing an immutable
   release. Rerun this read-only gate immediately before publication if
   anything changes or the owner-approved candidate becomes stale.

Example for a future approved candidate (replace values with verified ones;
not a profile for every project):

```powershell
python -B scripts/public_baseline.py --plan --repo LanceOsom/EXAMPLE `
  --repo-id 123456 --sha APPROVED_FULL_SHA --required-check "windows-locked" `
  --language rust --language actions --pr-witness 12
python -B scripts/public_baseline.py --check --repo LanceOsom/EXAMPLE `
  --repo-id 123456 --sha APPROVED_FULL_SHA --required-check "windows-locked" `
  --language rust --language actions --artifact C:\staging\candidate.zip `
  --artifact-sha256 APPROVED_64_HEX_DIGEST `
  --signer LanceOsom/.github/.github/workflows/windows-candidate-provenance.yml `
  --signer-sha PINNED_SIGNER_COMMIT
```

Exit 0 means only this exact read-only gate passed. Exit 1 is a blocker;
exit 2 is a plan, which is never a release authorization. Do not use a cached
receipt to bypass an actual API check. The helper only calls GET and
`gh attestation verify`, does not read credentials, and never creates releases,
scans, settings, PRs, or branches.

**Coverage limits:** the public REST analysis record documents exact ref, SHA,
language (environment/category), error, warning, and rules/results counts.
All configured languages must have a successful current scan; a configured
setting or HTTP 202 alone is insufficient. This is **language coverage**, not the
percentage/identity of files scanned, which GitHub exposes in its CodeQL tool
status UI. Do not fabricate per-file coverage, use this as a guarantee of no
vulnerabilities, or treat Linux no-build Rust analysis as Windows-native
testing. If a release requires file-coverage evidence, obtain it via the
trusted UI for the exact analyses or block. Any reported findings still need
normal release security triage. Standard hosted runners on public repositories
are free; do not enable paid security, use larger runners, or introduce AI.

Official references:
- [Default setup](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/configure-code-scanning/configure-code-scanning) and [analysis API](https://docs.github.com/en/rest/code-scanning/code-scanning#list-code-scanning-analyses-for-a-repository)
- [Repository security settings API](https://docs.github.com/en/rest/repos/repos), [branch rules API](https://docs.github.com/en/rest/repos/rules), [classic branch protection API](https://docs.github.com/en/rest/branches/branch-protection)
- [Attestation verification CLI](https://cli.github.com/manual/gh_attestation_verify)
- [Personal-account defaults](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-dot-github-directories-and-repositories)
