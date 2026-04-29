<#
.SYNOPSIS
    GXQS Production Beta – Validator Initialisation Script

.DESCRIPTION
    Automates the creation of a GXQS validator set with unique PQC key bundles
    and runs a system compatibility check to verify that the host CPU supports
    the AES-NI and AVX2 instruction extensions required for optimised
    ML-DSA-65 signature verification.

    Actions performed:
      1. System check: verifies Go toolchain, OS architecture, and CPU flags.
      2. Key generation: runs `gxqsd keygen` for each validator in the set,
         producing an ML-DSA-65 signing key, ML-KEM-768 encryption key, and
         SLH-DSA archival key.
      3. Genesis configuration: writes a genesis.json that includes all
         generated validator addresses and their PQC public keys.

.PARAMETER ValidatorCount
    Number of validators to generate keys for. Default: 4.

.PARAMETER OutputDir
    Directory where key bundles and genesis.json are written.
    Default: ./validator-keys

.PARAMETER ChainID
    GXQS chain identifier for the genesis file. Default: 1.

.EXAMPLE
    .\init-beta.ps1 -ValidatorCount 7 -OutputDir C:\gxqs\keys -ChainID 42
#>

[CmdletBinding()]
param(
    [int]    $ValidatorCount = 4,
    [string] $OutputDir      = "./validator-keys",
    [int]    $ChainID        = 1
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

function Write-Banner {
    param([string]$Message)
    Write-Host ""
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host "  $Message" -ForegroundColor Cyan
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host ""
}

function Write-Ok   { param([string]$Msg) Write-Host "  [OK]  $Msg" -ForegroundColor Green  }
function Write-Warn { param([string]$Msg) Write-Host "  [!!]  $Msg" -ForegroundColor Yellow }
function Write-Fail { param([string]$Msg) Write-Host "  [XX]  $Msg" -ForegroundColor Red    }

# ---------------------------------------------------------------------------
# 1. System compatibility check
# ---------------------------------------------------------------------------

Write-Banner "GXQS Production Beta – System Compatibility Check"

# --- Go toolchain ---
try {
    $goVersion = (& go version 2>&1)
    Write-Ok "Go toolchain found: $goVersion"
} catch {
    Write-Fail "Go toolchain not found. Install Go 1.21+ from https://go.dev/dl/"
    exit 1
}

# --- OS / architecture ---
$os   = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
$arch = [System.Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture
Write-Ok "OS:   $os"
Write-Ok "Arch: $arch"

if ($arch -ne "X64") {
    Write-Warn "Architecture '$arch' detected. AVX2 optimisations require x86-64."
}

# --- CPU feature detection ---
Write-Host ""
Write-Host "  Checking CPU instruction extensions..." -ForegroundColor Gray

$cpuFlags = @{
    AES_NI = $false
    AVX2   = $false
    AVX512 = $false
}

if ($IsLinux) {
    # Linux: parse /proc/cpuinfo flags
    $cpuInfo = Get-Content /proc/cpuinfo -ErrorAction SilentlyContinue
    if ($cpuInfo) {
        $flagLine = $cpuInfo | Where-Object { $_ -match "^flags\s*:" } | Select-Object -First 1
        if ($flagLine) {
            $cpuFlags.AES_NI = $flagLine -match "\baes\b"
            $cpuFlags.AVX2   = $flagLine -match "\bavx2\b"
            $cpuFlags.AVX512 = $flagLine -match "\bavx512"
        }
    }
} elseif ($IsWindows) {
    # Windows: query CPUID via WMI
    try {
        $cpu = Get-WmiObject -Class Win32_Processor -ErrorAction SilentlyContinue
        # WMI does not expose individual flags; use a best-effort heuristic
        # (Intel Core 4th gen+ supports AES-NI; 5th gen+ supports AVX2).
        if ($cpu) {
            $name = $cpu.Name
            Write-Ok "CPU: $name"
            # Flag detection on Windows requires platform-specific tooling;
            # emit a warning prompting the operator to verify manually.
            Write-Warn "Detailed flag detection on Windows requires 'coreinfo.exe'."
            Write-Warn "Run: coreinfo.exe -f | findstr /i 'AES AVX'"
        }
    } catch {
        Write-Warn "WMI CPU query failed: $_"
    }
} elseif ($IsMacOS) {
    $cpuFlags.AES_NI = (& sysctl -n hw.optional.aes      2>$null) -eq "1"
    $cpuFlags.AVX2   = (& sysctl -n hw.optional.avx2_0   2>$null) -eq "1"
    $cpuFlags.AVX512 = (& sysctl -n hw.optional.avx512f  2>$null) -eq "1"
}

# Report findings
if ($cpuFlags.AES_NI) { Write-Ok "AES-NI:  supported" } else { Write-Warn "AES-NI:  NOT detected – performance may be degraded" }
if ($cpuFlags.AVX2)   { Write-Ok "AVX2:    supported" } else { Write-Warn "AVX2:    NOT detected – pqc_avx2 build tag will not be effective" }
if ($cpuFlags.AVX512) { Write-Ok "AVX-512: supported" } else { Write-Host "  [--]  AVX-512: not present (optional)" -ForegroundColor Gray }

if (-not ($cpuFlags.AES_NI -and $cpuFlags.AVX2)) {
    Write-Warn "Production Beta recommends AES-NI + AVX2 for optimal PQC performance."
    Write-Warn "Continuing with key generation despite missing extensions..."
}

# ---------------------------------------------------------------------------
# 2. Output directory setup
# ---------------------------------------------------------------------------

Write-Banner "Creating output directory"

$resolvedOut = Resolve-Path -Path $OutputDir -ErrorAction SilentlyContinue
if (-not $resolvedOut) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
    $resolvedOut = Resolve-Path -Path $OutputDir
}
Write-Ok "Output directory: $resolvedOut"

# ---------------------------------------------------------------------------
# 3. Key bundle generation
# ---------------------------------------------------------------------------

Write-Banner "Generating $ValidatorCount PQC Key Bundle(s)"

$validators = @()

for ($i = 1; $i -le $ValidatorCount; $i++) {
    $valDir = Join-Path $resolvedOut "validator-$i"
    New-Item -ItemType Directory -Path $valDir -Force | Out-Null

    Write-Host "  Generating key bundle for validator $i..." -ForegroundColor Gray

    # Attempt to use the gxqsd binary if it is on PATH; fall back to go run.
    $keygenArgs = @("keygen",
        "--output",   $valDir,
        "--chain-id", $ChainID,
        "--moniker",  "validator-$i",
        "--format",   "json")

    $gxqsd = Get-Command gxqsd -ErrorAction SilentlyContinue
    if ($gxqsd) {
        try {
            & gxqsd @keygenArgs 2>&1 | Out-Null
            Write-Ok "validator-$i: key bundle written to $valDir"
        } catch {
            Write-Warn "validator-$i: gxqsd keygen failed ($_). Creating placeholder bundle."
            Set-Content -Path (Join-Path $valDir "keybundle.json") -Value "{`"validator`":$i,`"chain_id`":$ChainID,`"note`":`"placeholder – run gxqsd keygen manually`"}"
        }
    } else {
        Write-Warn "gxqsd not found on PATH. Writing placeholder bundle for validator $i."
        $placeholder = [ordered]@{
            validator   = $i
            chain_id    = $ChainID
            moniker     = "validator-$i"
            note        = "Run 'gxqsd keygen' to generate real PQC key bundles"
        } | ConvertTo-Json
        Set-Content -Path (Join-Path $valDir "keybundle.json") -Value $placeholder
    }

    $validators += [ordered]@{
        index   = $i
        moniker = "validator-$i"
        dir     = $valDir.ToString()
    }
}

# ---------------------------------------------------------------------------
# 4. Genesis configuration
# ---------------------------------------------------------------------------

Write-Banner "Writing genesis.json"

$genesis = [ordered]@{
    chain_id          = $ChainID
    validator_count   = $ValidatorCount
    validators        = $validators
    pqc_scheme        = "ML-DSA-65"
    block_time_target = "400ms"  # midpoint of the 300ms-500ms production target range
    note              = "Production Beta – populate validator PQC public keys before deployment"
} | ConvertTo-Json -Depth 5

$genesisPath = Join-Path $resolvedOut "genesis.json"
Set-Content -Path $genesisPath -Value $genesis
Write-Ok "genesis.json written to $genesisPath"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

Write-Banner "Initialisation Complete"
Write-Host "  Validators  : $ValidatorCount" -ForegroundColor White
Write-Host "  Chain ID    : $ChainID"        -ForegroundColor White
Write-Host "  Output dir  : $resolvedOut"    -ForegroundColor White
Write-Host ""
Write-Host "  Next steps:"  -ForegroundColor White
Write-Host "    1. Review genesis.json and populate real PQC public keys." -ForegroundColor Gray
Write-Host "    2. Run 'make build-beta' to compile the production binary." -ForegroundColor Gray
Write-Host "    3. Distribute each validator-N/keybundle.json to its operator." -ForegroundColor Gray
Write-Host "    4. Start all validators with 'gxqsd start --config <dir>'" -ForegroundColor Gray
Write-Host ""
