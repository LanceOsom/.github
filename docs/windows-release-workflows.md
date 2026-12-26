# Shared Windows Rust distribution (candidate)

Use the existing public `LanceOsom/.github` repository. A public reusable workflow is accessible to public callers and permitted private callers; a private reusable workflow cannot cover public callers. Pin **the reviewed full commit SHA** in every caller. Do not pass secrets or `secrets: inherit`. See [GitHub reuse workflows](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows) and [reuse access and permissions](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations).

## Minimal caller example

After the shared workflow PR is verified and merged, replace `PINNED_REVIEWED_SHA` below with that exact full commit SHA. Put the following in each approved project's `.github/workflows/distribution.yml`. Start with AgentUp. Keep each project's existing CI, MSRV, source audits, installer/Store/WinGet validation until the reusable workflow earns parity. No new repository is needed.

```yaml
name: Windows portable distribution
on:
  push:
    branches: [main]
  workflow_dispatch:
    inputs:
      create_draft:
        description: Create an unpublished unsigned release draft
        type: boolean
        default: false
      approved_sha:
        description: Exact main commit approved for draft (required for draft only)
        type: string
        required: false
permissions:
  contents: read
jobs:
  candidate:
    uses: LanceOsom/.github/.github/workflows/windows-rust-candidate.yml@PINNED_REVIEWED_SHA
    permissions:
      contents: read
  provenance:
    needs: candidate
    uses: LanceOsom/.github/.github/workflows/windows-candidate-provenance.yml@PINNED_PROVENANCE_SHA
    permissions:
      contents: read
      id-token: write
      attestations: write
    with:
      version: ${{ needs.candidate.outputs.version }}
      artifact_name: ${{ needs.candidate.outputs.artifact_name }}
      zip_sha256: ${{ needs.candidate.outputs.zip_sha256 }}
      signer_sha: PINNED_PROVENANCE_SHA
  draft:
    if: github.event_name == 'workflow_dispatch' && inputs.create_draft
    needs: [candidate, provenance]
    uses: LanceOsom/.github/.github/workflows/windows-draft-release.yml@PINNED_PROVENANCE_SHA
    permissions:
      contents: write
      attestations: read
    with:
      approved_sha: ${{ inputs.approved_sha }}
      version: ${{ needs.candidate.outputs.version }}
      artifact_name: ${{ needs.candidate.outputs.artifact_name }}
      zip_sha256: ${{ needs.candidate.outputs.zip_sha256 }}
      signer_sha: PINNED_PROVENANCE_SHA
```

**Staged rollout:** keep the existing read-only candidate pin unchanged. Replace `PINNED_PROVENANCE_SHA` with the reviewed merged provenance workflow SHA in both the `uses` and `signer_sha` fields. First add only the provenance job to one public repository and verify the real signed claims for the exact ZIP and manifest; enable the draft caller only with separate approval after that hosted proof. GitHub Free/Pro/Team artifact attestations are public-repository-only; private repositories stay candidate-only. Never add OIDC or attestation write access to the build job. See [GitHub artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).

Trusted main pushes automatically retain an unsigned portable ZIP, checksums and source manifest. A manually dispatched, exact-SHA-approved run may create an **unpublished** prerelease draft after separately validating its own artifact. Build job has only read permission. Separate provenance job downloads only the current run candidate, independently validates the exact artifact, then generates native SLSA build provenance for the ZIP and manifest with a pinned official action. It cryptographically verifies both subjects against exact source commit, main ref, signer workflow path and pinned signer commit. Draft job has no OIDC permission, checks both uploaded attestations with the same constraints before any release mutation, and never checks out or executes project code. Missing, invalid or unavailable provenance fails closed. These attestations are not Authenticode signatures. The draft job serializes by caller repository and requested tag. It requires complete authenticated release enumeration (including drafts) and exact tag absence, then creates an unpublished draft and verifies every asset digest and the draft by its numeric ID. Any error stops without publishing or deleting the draft. Existing tags/releases are never overwritten, no public publishing, signing, WinGet/Store submissions, or marketplace credentials. Owner reviews draft, release history/version, licensing/privacy, Windows smoke tests, security reporting and checksum before explicit publishing. A hash is not a signature; do not bypass Windows security warnings.

Allowlist: AgentUp (MSVC, two executables) and Butler (MSVC, notices included). CursorPop GNU candidate and draft are intentionally blocked until its pinned prerequisites and hosted proof, Cargo version, and prior tag history are reconciled. Nothing replaces existing project-specific packaging. Initial shared workflow still needs hosted validation one project at a time; pin updates only after verification. Build reproducibility is within the same pinned runner/toolchain, not across SDK versions; ZIP metadata itself need not be byte-reproducible. Different compiler/platform or product needs a separately reviewed profile. Source download is via `cargo fetch --locked` and subsequent checks/builds are offline. No arbitrary shell arguments from inputs.

The shared repository has a read-only PR/main workflow validator: checksum-pinned actionlint 1.7.12 and SHA-pinned zizmor action with analyzer 1.33.1, offline audits, no GitHub Advanced Security or AI calls. Hosted validation is required before adoption.
