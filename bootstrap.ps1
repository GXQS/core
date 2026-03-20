#!/usr/bin/env pwsh
# bootstrap.ps1 — GXQS Strict Invariants Check
#
# Run from the repository root:
#   pwsh bootstrap.ps1
#
# Exit codes:
#   0  All invariants satisfied.
#   1  One or more invariants violated; details printed above the final line.
#
# ---
# What is checked (hard failures):
#   1. No classical-crypto identifiers (ecdsa, "crypto/rsa", secp256k1,
#      "crypto/elliptic") in any Go source file in the consensus-critical
#      packages (consensus, types, network, node, crypto).
#   2. The FinalityTimeout constant is defined and equals "2 * time.Second" in
#      the consensus package.
#   3. The PQCSigMinBytes / PQCSigMaxBytes constants are defined in the
#      consensus package (signature-size invariant).
#   4. The BlockHeader.Validate method is defined in the types package
#      (signature-size validation invariant).
#   5. `go build ./...` succeeds (compile-time correctness).
#
# What is checked (informational, no hard failure):
#   - Propagation budget note: ML-DSA-65 signatures are 3 309 bytes.
#     At 100 Mbps, raw transmission ≈ 0.26 ms — well inside the 500 ms budget.
#     Verification latency ≈ 0.5–0.9 ms per core (circl benchmark).
#     These are heuristics, not verified benchmarks in this script.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$fail = $false

Write-Host ""
Write-Host "=== GXQS Strict Invariants Check ==="
Write-Host ""

# ---------------------------------------------------------------------------
# 1. Classical-crypto scan
# ---------------------------------------------------------------------------
Write-Host "[1/5] Scanning for classical-crypto references in consensus-critical packages..."

$criticalDirs = @("consensus", "types", "network", "node", "crypto")
$classicalPatterns = @("ecdsa", '"crypto/rsa"', "secp256k1", '"crypto/elliptic"')
$classicalHits = @()

foreach ($dir in $criticalDirs) {
    if (-not (Test-Path $dir)) { continue }
    $goFiles = Get-ChildItem -Path $dir -Recurse -Filter "*.go" -File
    foreach ($f in $goFiles) {
        $content = Get-Content $f.FullName -Raw
        foreach ($pat in $classicalPatterns) {
            if ($content -match [regex]::Escape($pat)) {
                $classicalHits += "$($f.FullName): matched '$pat'"
            }
        }
    }
}

if ($classicalHits.Count -gt 0) {
    Write-Host "  FAIL: classical-crypto references detected:"
    foreach ($h in $classicalHits) { Write-Host "    $h" }
    $fail = $true
} else {
    Write-Host "  PASS: no classical-crypto references found."
}

# ---------------------------------------------------------------------------
# 2. FinalityTimeout = 2 * time.Second
# ---------------------------------------------------------------------------
Write-Host "[2/5] Verifying FinalityTimeout = 2 * time.Second in consensus package..."

$pacemakerFile = "consensus/pacemaker.go"
if (-not (Test-Path $pacemakerFile)) {
    Write-Host "  FAIL: $pacemakerFile not found."
    $fail = $true
} else {
    $content = Get-Content $pacemakerFile -Raw
    if ($content -match 'FinalityTimeout\s*=\s*2\s*\*\s*time\.Second') {
        Write-Host "  PASS: FinalityTimeout = 2 * time.Second confirmed."
    } else {
        Write-Host "  FAIL: FinalityTimeout is missing or not equal to 2 * time.Second."
        $fail = $true
    }
}

# ---------------------------------------------------------------------------
# 3. PQC signature-size constants present
# ---------------------------------------------------------------------------
Write-Host "[3/5] Verifying PQCSigMinBytes / PQCSigMaxBytes in consensus package..."

$qcFile = "consensus/quorum_certificate.go"
if (-not (Test-Path $qcFile)) {
    Write-Host "  FAIL: $qcFile not found."
    $fail = $true
} else {
    $qcContent = Get-Content $qcFile -Raw
    $minOk = $qcContent -match 'PQCSigMinBytes'
    $maxOk = $qcContent -match 'PQCSigMaxBytes'
    if ($minOk -and $maxOk) {
        Write-Host "  PASS: PQCSigMinBytes and PQCSigMaxBytes are defined."
    } else {
        Write-Host "  FAIL: PQCSigMinBytes or PQCSigMaxBytes missing from $qcFile."
        $fail = $true
    }
}

# ---------------------------------------------------------------------------
# 4. BlockHeader.Validate method present
# ---------------------------------------------------------------------------
Write-Host "[4/5] Verifying BlockHeader.Validate in types package..."

$typesFile = "types/types.go"
if (-not (Test-Path $typesFile)) {
    Write-Host "  FAIL: $typesFile not found."
    $fail = $true
} else {
    $typesContent = Get-Content $typesFile -Raw
    if ($typesContent -match 'func \(h \*BlockHeader\) Validate\(\)') {
        Write-Host "  PASS: BlockHeader.Validate method found."
    } else {
        Write-Host "  FAIL: BlockHeader.Validate method not found in $typesFile."
        $fail = $true
    }
}

# ---------------------------------------------------------------------------
# 5. Build check
# ---------------------------------------------------------------------------
Write-Host "[5/5] Running go build ./..."

try {
    $buildOutput = & go build ./... 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Host "  FAIL: go build failed:"
        Write-Host $buildOutput
        $fail = $true
    } else {
        Write-Host "  PASS: go build ./... succeeded."
    }
} catch {
    Write-Host "  FAIL: go build threw an exception: $_"
    $fail = $true
}

# ---------------------------------------------------------------------------
# Informational: propagation budget note
# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "[INFO] Propagation budget (heuristic, not a tested invariant):"
Write-Host "  ML-DSA-65 signature size : 3 309 bytes"
Write-Host "  Full block header (~3 KB) at 100 Mbps : ~0.26 ms raw transmission"
Write-Host "  Dilithium verify latency  : ~0.5-0.9 ms per core (circl)"
Write-Host "  Target propagation budget : 500 ms — well within range at realistic fanout"
Write-Host "  NOTE: actual P2P latency depends on topology; run benchmarks to confirm."
Write-Host ""

# ---------------------------------------------------------------------------
# Final result
# ---------------------------------------------------------------------------
if ($fail) {
    Write-Host "=== BUILD FAILED: one or more invariants violated (see above) ==="
    exit 1
} else {
    Write-Host "=== ALL INVARIANTS SATISFIED ==="
    exit 0
}
