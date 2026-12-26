"""Offline regression fixtures for the exact reusable workflow run blocks.

No real GitHub API, model, or release calls. The mock fails on unexpected routes.
"""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DRAFT = (ROOT / ".github/workflows/windows-draft-release.yml").read_text(encoding="utf-8")
BUILD = (ROOT / ".github/workflows/windows-rust-candidate.yml").read_text(encoding="utf-8")
PROVENANCE = (ROOT / ".github/workflows/windows-candidate-provenance.yml").read_text(encoding="utf-8")
SHA = "1" * 40
SIGNER = "a" * 40
REPO = "LanceOsom/agentup"
ZIP = "agentup-v0.2.0-windows-x64-unsigned.zip"
ARTIFACT = "portable-agentup-" + SHA

def extract(workflow, name):
    # Fixed-indent YAML literal blocks, avoiding a third-party parser dependency.
    marker = "      - name: " + name + "\n"
    assert workflow.count(marker) == 1, name
    step = workflow.split(marker, 1)[1].split("\n      - ", 1)[0]
    body = step.split("        run: |\n", 1)[1]
    return "\n".join(line[10:] for line in body.splitlines() if line.startswith("          ")) + "\n"

def run(script, cwd, env, should_pass, label, prefix="", expected_error=None):
    file = cwd / "fixture-run.ps1"
    file.write_text("$ErrorActionPreference='Stop'\n" + prefix + "\n" + script, encoding="utf-8")
    result = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", str(file)],
                            cwd=cwd, env=env, text=True, encoding="utf-8", errors="replace",
                            capture_output=True, timeout=60, check=False)
    if (result.returncode == 0) != should_pass:
        raise AssertionError(f"{label}: rc={result.returncode}\n{result.stdout}\n{result.stderr}")
    if expected_error:
        candidates = (expected_error,) if isinstance(expected_error, str) else expected_error
        if not any(message in (result.stdout + result.stderr) for message in candidates):
            raise AssertionError(f"{label}: wrong rejection reason: {result.stdout}\n{result.stderr}")
    print("PASS:", label)
    return result

def digest(data):
    return hashlib.sha256(data).hexdigest()

def fixture(root):
    cand = root / "candidate"
    cand.mkdir()
    files = {name: ("fixture " + name).encode() for name in ("agentup.exe","agentupw.exe","LICENSE","README.md")}
    sums = "".join(digest(data) + "  " + name + "\n" for name, data in files.items()).encode()
    with zipfile.ZipFile(cand / ZIP, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
        archive.writestr("SHA256SUMS.txt", sums)
    (cand / "SHA256SUMS.txt").write_bytes(sums)
    zip_sha = digest((cand / ZIP).read_bytes())
    manifest = {"schema":1,"repository":REPO,"commit":SHA,"version":"0.2.0",
                "toolchain":"1.100.1-x86_64-pc-windows-msvc","archive":ZIP,"archive_sha256":zip_sha,
                "artifact":ARTIFACT,"unsigned":True}
    (cand / "release-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return manifest

MOCK = r"""
$global:LASTEXITCODE = 0
$global:posted = $false
$global:assets = @()
$global:requests = @()
function gh {
  $a = @($args)
  if ($a[0] -cne 'api') { throw 'Unexpected non-API GH command' }
  $global:LASTEXITCODE = 0
  $global:requests += ($a -join ' ')
  $base = 'repos/LanceOsom/agentup'
  $tag = 'v0.2.0'
  $draft = @{id=99;tag_name=$tag;target_commitish=$env:GITHUB_SHA;draft=$true;prerelease=$true;html_url='https://example.invalid/drafts/99';assets=$global:assets}
  if ($a -ccontains '--include') {
    if ($env:MOCK_MODE -ceq 'tag_exists') { 'HTTP/2.0 200 OK'; return }
    $global:LASTEXITCODE = 1
    if ($env:MOCK_MODE -ceq 'tag_unavailable') { 'HTTP/2.0 403 Forbidden' } else { 'HTTP/2.0 404 Not Found' }
    return
  }
  if ($a -ccontains '--paginate') {
    if ($a -cnotcontains '--slurp' -or $a -cnotcontains "$base/releases?per_page=100") { throw 'Incomplete pagination request' }
    if (!$global:posted -and $env:MOCK_MODE -ceq 'duplicate') { '[[],[{"id":7,"tag_name":"v0.2.0","draft":true}]]'; return }
    if (!$global:posted -and $env:MOCK_MODE -ceq 'pagination_failure') { '[[]]'; $global:LASTEXITCODE = 1; return }
    if (!$global:posted -and $env:MOCK_MODE -ceq 'invalid_page') { '[{}]'; return }
    if (!$global:posted -and $env:MOCK_MODE -ceq 'invalid_record') { '[[{"id":7}]]'; return }
    if (!$global:posted) { '[[]]'; return }
    if ($env:MOCK_MODE -ceq 'same_tag_race') { '[[{"id":99,"tag_name":"v0.2.0"},{"id":100,"tag_name":"v0.2.0"}]]'; return }
    '[[{"id":99,"tag_name":"v0.2.0","draft":true}]]'; return
  }
  if ($a -ccontains '--method' -and $a -ccontains 'POST' -and $a -ccontains "$base/releases") {
    if ($global:posted) { throw 'Duplicate create' }
    if ($a -cnotcontains 'Content-Type: application/json') { throw 'JSON content type missing' }
    $request = Get-Content -LiteralPath draft-request.json -Raw | ConvertFrom-Json
    if (!$request.draft -or !$request.prerelease -or $request.target_commitish -cne $env:GITHUB_SHA -or $request.tag_name -cne $tag) { throw 'Unsafe create request' }
    $global:posted = $true
    if ($env:MOCK_MODE -ceq 'wrong_create_sha') { $draft.target_commitish = '2' * 40 }
    $draft | ConvertTo-Json -Depth 8 -Compress; return
  }
  if ($a -ccontains '--method' -and $a -ccontains 'POST') {
    if (!$global:posted) { throw 'Asset upload before draft creation' }
    $url = @($a | Where-Object { $_ -clike 'https://uploads.github.com/*' })
    if ($url.Count -ne 1 -or $url[0] -cnotmatch '\Ahttps://uploads\.github\.com/repos/LanceOsom/agentup/releases/99/assets\?name=(.+)\z') { throw 'Upload must use exact numeric release ID' }
    $name = [uri]::UnescapeDataString($matches[1])
    $path = "candidate/$name"
    if ($a -cnotcontains $path) { throw 'Wrong upload file' }
    $item = Get-Item -LiteralPath $path
    if ($a -cnotcontains 'Content-Type: application/octet-stream' -or $a -cnotcontains "Content-Length: $($item.Length)") { throw 'Invalid upload headers' }
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant()
    $asset = @{id=[int](200+$global:assets.Count);name=$name;state='uploaded';size=$item.Length;digest="sha256:$hash"}
    if ($env:MOCK_MODE -ceq 'wrong_upload_digest') { $asset.digest = "sha256:"+('0'*64) }
    $global:assets += $asset
    $asset | ConvertTo-Json -Compress; return
  }
  if ($a -ccontains "$base/releases/99") {
    if (!$global:posted) { throw 'GET before create' }
    $draft.assets = $global:assets
    if ($env:MOCK_MODE -ceq 'wrong_read_id') { $draft.id = 100 }
    if ($env:MOCK_MODE -ceq 'wrong_read_digest') { $draft.assets[0].digest = "sha256:"+('0'*64) }
    $draft | ConvertTo-Json -Depth 8 -Compress; return
  }
  throw 'Unexpected GH endpoint; tag-based draft lookup forbidden'
}
"""

def main():
    assert shutil.which("pwsh"), "PowerShell required"
    dollar = chr(36)
    assert "group: windows-release-" + dollar + "{{ github.repository }}-v" + dollar + "{{ inputs.version }}" in DRAFT
    assert "cancel-in-progress: false" in DRAFT
    print("PASS: same caller/tag concurrency serialized")
    with tempfile.TemporaryDirectory(prefix="draft-workflow-fixtures-") as tmp:
        root = Path(tmp)
        base = os.environ.copy()
        base.update(GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main",
                    GITHUB_SHA=SHA, APPROVED_SHA=SHA, GITHUB_REPOSITORY=REPO,
                    VERSION="0.2.0", SIGNER_SHA=SIGNER, ARTIFACT_NAME=ARTIFACT, GITHUB_ENV=str(root/"env.txt"),
                    ZIP_NAME=ZIP, SLUG="agentup", FILES="agentup.exe,agentupw.exe,LICENSE,README.md")
        manifest = fixture(root)
        base["ZIP_SHA256"] = manifest["archive_sha256"]
        guard = extract(DRAFT, "Require explicit exact-SHA dispatch and allowed repository")
        build_guard = extract(BUILD, "Reject untrusted event, branch or repository")
        verify = extract(DRAFT, "Independently verify artifact without executing it")
        create = extract(DRAFT, "Create unpublished unsigned prerelease draft only")
        run(guard,root,base,True,"valid dispatch")
        # Invalid values must not write any GITHUB_ENV lines.
        for label,updates in [
            ("uppercase exact SHA",{"APPROVED_SHA":"A"*40,"GITHUB_SHA":"A"*40}),
            ("newline injection in version",{"VERSION":"0.2.0\nEVIL=1"}),
            ("trailing LF in version",{"VERSION":"0.2.0\n"}),
            ("uppercase ZIP hash",{"ZIP_SHA256":"A"*64}),
            ("newline ZIP hash",{"ZIP_SHA256":"1"*64+"\n"}),
            ("newline signer SHA",{"SIGNER_SHA":SIGNER+"\n"}),
        ]:
            (root/"env.txt").write_text("")
            reason = {"uppercase exact SHA":"Exact approved main SHA required", "newline signer SHA":"Invalid expected signer SHA"}.get(label, "Invalid release version or SHA-256")
            run(guard,root,{**base,**updates},False,label,expected_error=reason)
            assert not (root/"env.txt").read_bytes(), label
        run(build_guard,root,{**base,"GITHUB_REPOSITORY":"LanceOsom/cursorpop"},False,"CursorPop GNU disabled",expected_error="CursorPop GNU distribution blocked")
        run(build_guard,root,{**base,"GITHUB_SHA":"A"*40},False,"candidate uppercase SHA",expected_error="Trusted main push or dispatch required")
        run(build_guard,root,{**base,"GITHUB_SHA":"1"*40+"\n"},False,"candidate newline SHA",expected_error="Trusted main push or dispatch required")
        run(verify,root,base,True,"valid bounded ZIP and provenance")
        mpath=root/"candidate"/"release-manifest.json"
        for label,changes in [
            ("wrong toolchain",{"toolchain":"gnu"}),
            ("string unsigned",{"unsigned":"true"}),
            ("array provenance",{"repository":[REPO]}),
            ("unexpected manifest key",{"private":"unexpected"}),
        ]:
            mpath.write_text(json.dumps({**manifest,**changes}),encoding="utf-8")
            reason = {"unexpected manifest key":"Unexpected or duplicate manifest keys","array provenance":"Manifest field must be a string"}.get(label,"Artifact manifest/SHA mismatch")
            run(verify,root,base,False,label,expected_error=reason)
        mpath.write_text(json.dumps(manifest)[:-1]+',"schema":1}',encoding="utf-8")
        run(verify,root,base,False,"duplicate manifest key",expected_error="Unexpected or duplicate manifest keys")
        mpath.write_text(json.dumps(manifest),encoding="utf-8")
        zpath=root/"candidate"/ZIP
        original=zpath.read_bytes()
        bad=bytearray(original)
        c=bad.index(b"PK\x01\x02") # central-directory uncompressed-size field
        bad[c+24:c+28]=(1).to_bytes(4,"little")
        zpath.write_bytes(bad)
        corrupt={**manifest,"archive_sha256":digest(bad)}
        mpath.write_text(json.dumps(corrupt),encoding="utf-8")
        # .NET may reject the corrupt declared size at CRC validation, expose
        # excess/truncated bytes, or truncate the stream and fail the content
        # digest. All are specific fail-closed outcomes for this corrupt archive.
        # The ZIP hash and manifest deliberately match the corrupted ZIP so
        # this fixture cannot pass merely by hitting the outer SHA check.
        run(
            verify, root, {**base, "ZIP_SHA256": digest(bad)}, False,
            "corrupt ZIP declared size rejected",
            expected_error=(
                "ZIP streamed size exceeds bound",
                "ZIP streamed size does not match entry",
                "CRC32 checksum",
                "ZIP checksum mismatch: agentup.exe",
            ),
        )
        zpath.write_bytes(original); mpath.write_text(json.dumps(manifest),encoding="utf-8")

        # Exercise the exact production streaming guard independently of ZIP
        # decompressor behavior. A MemoryStream delivers the chosen byte count
        # unchanged on Windows and Linux; no production code is duplicated.
        start = "$hasher = [Security.Cryptography.IncrementalHash]::CreateHash"
        end = "} finally { $hasher.Dispose(); $stream.Dispose() }"
        assert verify.count(start) == 1 and verify.count(end) == 1
        stream_guard = start + verify.split(start, 1)[1].split(end, 1)[0] + end
        def stream_setup(length, total):
            return (
                "$stream = [IO.MemoryStream]::new([byte[]]@(1,2,3))\n"
                f"$entry = [pscustomobject]@{{Length={length}}}\n"
                f"[long]$total = {total}\n"
            )
        expected_digest = digest(bytes([1, 2, 3]))
        run(
            stream_setup(3, 0) + stream_guard
            + f"\nif ($hash -cne '{expected_digest}' -or $total -ne 3) {{ throw 'Valid stream digest/count mismatch' }}\n",
            root, base, True, "stream guard valid bytes/count/digest",
        )
        run(
            stream_setup(2, 0) + stream_guard, root, base, False,
            "stream guard actual bytes above declared size",
            expected_error="ZIP streamed size exceeds bound",
        )
        run(
            stream_setup(4, 0) + stream_guard, root, base, False,
            "stream guard actual bytes below declared size",
            expected_error="ZIP streamed size does not match entry",
        )
        run(
            stream_setup(3, 200 * 1024 * 1024 - 2) + stream_guard, root, base, False,
            "stream guard aggregate bound",
            expected_error="ZIP streamed size exceeds bound",
        )
        # The isolated attestation job and draft must use the identical audited
        # artifact verifier, and the draft provenance gate must precede POST.
        provenance_guard = extract(PROVENANCE, "Require trusted main candidate and allowed repository")
        assert extract(PROVENANCE, "Independently verify artifact without executing it") == verify
        assert DRAFT.index("Require cryptographic provenance for both exact subjects") < DRAFT.index("Create unpublished unsigned prerelease draft only")
        assert "id-token: write" not in BUILD and "attestations: write" not in BUILD and "id-token: write" not in DRAFT
        run(provenance_guard, root, {**base, "GITHUB_EVENT_NAME": "push"}, True, "provenance trusted main push")
        run(provenance_guard, root, {**base, "GITHUB_EVENT_NAME": "pull_request"}, False, "provenance PR blocked", expected_error="Trusted main candidate required")
        run(provenance_guard, root, {**base, "SIGNER_SHA": SIGNER.upper() + "\n"}, False, "provenance malformed signer blocked", expected_error="Invalid expected signer SHA")
        verify_attestation = extract(DRAFT, "Require cryptographic provenance for both exact subjects")
        verify_bundle = extract(PROVENANCE, "Require cryptographic provenance for both exact subjects")
        assert verify_bundle.replace("--bundle $env:ATTESTATION_BUNDLE ", "").replace("stop before release", "stop without drafting") == verify_attestation
        provenance_mock = r"""
$global:LASTEXITCODE = 0
$global:verified = @()
function gh {
    $a = @($args)
    $expected = @('attestation','verify',"candidate/$($env:ZIP_NAME)")
    if ($global:verified.Count -eq 1) { $expected[2] = 'candidate/release-manifest.json' }
    if ($env:ATTESTATION_BUNDLE) { $expected += @('--bundle',$env:ATTESTATION_BUNDLE) }
    $expected += @('--repo',$env:GITHUB_REPOSITORY,'--signer-workflow','LanceOsom/.github/.github/workflows/windows-candidate-provenance.yml','--signer-digest',$env:SIGNER_SHA,'--source-digest',$env:GITHUB_SHA,'--source-ref','refs/heads/main','--deny-self-hosted-runners','--predicate-type','https://slsa.dev/provenance/v1')
    if ($a.Count -ne $expected.Count -or ($a -join '|') -cne ($expected -join '|')) { throw 'Unexpected attestation verification arguments' }
    $global:verified += $a[2]
    $global:LASTEXITCODE = 0
    if ($env:MOCK_MODE -ceq 'missing_zip' -or ($env:MOCK_MODE -ceq 'invalid_manifest' -and $global:verified.Count -eq 2)) { $global:LASTEXITCODE = 1 }
}
"""
        for mode, success in [("valid", True), ("missing_zip", False), ("invalid_manifest", False)]:
            # Run the exact draft gate before a synthetic mutation sentinel.
            marker = root / "draft-mutation.txt"
            marker.unlink(missing_ok=True)
            tail = "\nif ($global:verified.Count -ne 2) { throw 'Both subjects required' }; 'POST' | Set-Content draft-mutation.txt\n"
            run(verify_attestation + tail, root, {**base, "MOCK_MODE":mode}, success, "draft provenance " + mode, prefix=provenance_mock, expected_error=None if success else "Missing or invalid artifact provenance")
            assert marker.exists() == success
        run(verify_bundle + "\nif ($global:verified.Count -ne 2) { throw 'Both subjects required' }\n", root, {**base, "MOCK_MODE":"valid", "ATTESTATION_BUNDLE":"fixture-bundle.jsonl"}, True, "local provenance bundle both subjects", prefix=provenance_mock)
        for mode,success in [
            ("clean",True),("duplicate",False),("pagination_failure",False),("invalid_page",False),("invalid_record",False),
            ("tag_exists",False),("tag_unavailable",False),("wrong_create_sha",False),
            ("wrong_upload_digest",False),("wrong_read_id",False),("wrong_read_digest",False),
            ("same_tag_race",False),
        ]:
            # Negative early guards must not call POST; success must use ID/digest, simulated only.
            tail = ""
            if success:
                tail = "\nif (!$global:posted -or $global:assets.Count -ne 3 -or $global:requests.Count -ne 8) { throw 'Expected one draft create, 3 uploads and full exact-ID verification calls' }\n"
            if mode in {"duplicate","pagination_failure","invalid_page","invalid_record","tag_exists","tag_unavailable"}:
                wrapped = "try {\n"+create+"\n} catch { if ($global:posted) { exit 47 }; throw }\n"
            else:
                wrapped = create
            reasons = {
                "duplicate":"Release/draft already exists",
                "pagination_failure":"GitHub API request failed",
                "invalid_page":"Invalid release page",
                "invalid_record":"Invalid release record",
                "tag_exists":"Tag already exists",
                "tag_unavailable":"Could not prove tag absence",
                "wrong_create_sha":"failed exact verification",
                "wrong_upload_digest":"asset verification failed",
                "wrong_read_id":"failed exact verification",
                "wrong_read_digest":"asset verification failed",
                "same_tag_race":"unexpected same-tag conflict",
            }
            result=run(wrapped+tail,root,{**base,"MOCK_MODE":mode},success,mode,prefix=MOCK,expected_error=reasons.get(mode))
            assert result.returncode != 47, f"{mode}: unexpectedly mutated draft"
    print("All deterministic release workflow fixtures passed.")

if __name__ == "__main__":
    main()
