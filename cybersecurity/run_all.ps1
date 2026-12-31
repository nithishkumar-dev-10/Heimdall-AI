#Requires -Version 5.1
param(
    [string]$SandboxRoot = "C:\LabSandbox",
    [int]$BenignHoldoutPerVariant = 4,
    [switch]$AutoInstall
)

$ErrorActionPreference = "Stop"

# 1. Auto-detect script directory (handles being invoked from anywhere)
$ScriptsDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ScriptsDir)) {
    $ScriptsDir = Split-Path -Parent $MyInvocation.MyCommand.Path
}

$TracesDir = Join-Path $SandboxRoot "traces_etw"
$OutDir    = Join-Path $SandboxRoot "processed_etw"
$BundleDir = Join-Path $SandboxRoot "ransomware-telemetry-bundle"

# 2. Verify Administrator privileges (required for kernel ETW logman sessions)
$Identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$Principal = New-Object Security.Principal.WindowsPrincipal($Identity)
if (-not $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[!] This script must be run from an elevated (Administrator) PowerShell." -ForegroundColor Red
    Write-Host "    Right-click PowerShell -> Run as administrator, then re-run runall.ps1." -ForegroundColor Yellow
    exit 1
}

# 3. Verify required Windows ETW tools
foreach ($tool in @("logman", "tracerpt")) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        Write-Host "[!] Required Windows tool '$tool' not found in PATH." -ForegroundColor Red
        exit 1
    }
}

# 4. Detect Python launcher (prefers 'py', falls back to 'python')
$PyExe = $null
foreach ($candidate in @("py", "python")) {
    if (Get-Command $candidate -ErrorAction SilentlyContinue) {
        $PyExe = $candidate
        break
    }
}
if (-not $PyExe) {
    Write-Host "[!] Python not found in PATH. Install Python 3.10+ and re-run." -ForegroundColor Red
    exit 1
}
Write-Host "[+] Using Python launcher: $PyExe" -ForegroundColor Green

# 5. Verify required Python packages (with optional auto-install)
$RequiredModules = @(
    @{ Import = "pandas";   Pip = "pandas" },
    @{ Import = "numpy";    Pip = "numpy" },
    @{ Import = "watchdog"; Pip = "watchdog" },
    @{ Import = "psutil";   Pip = "psutil" },
    @{ Import = "win32api"; Pip = "pywin32" }
)

function Get-MissingPackages {
    $missing = @()
    foreach ($mod in $RequiredModules) {
        & $PyExe -c "import $($mod.Import)" 2>$null
        if ($LASTEXITCODE -ne 0) {
            $missing += $mod.Pip
        }
    }
    return $missing
}

$MissingPip = Get-MissingPackages

if ($MissingPip.Count -gt 0) {
    $pkgList = $MissingPip -join " "
    Write-Host "[!] Missing Python packages: $pkgList" -ForegroundColor Yellow

    $shouldInstall = $AutoInstall.IsPresent
    if (-not $shouldInstall) {
        $reply = Read-Host "Install missing packages now with '$PyExe -m pip install $pkgList'? [Y/n]"
        $shouldInstall = ([string]::IsNullOrWhiteSpace($reply) -or $reply -match "^[Yy]")
    }

    if ($shouldInstall) {
        Write-Host "[*] Installing: $pkgList ..." -ForegroundColor Cyan
        & $PyExe -m pip install @MissingPip
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[!] pip install failed with exit code $LASTEXITCODE." -ForegroundColor Red
            exit 1
        }

        # Re-verify imports after installation
        $StillMissing = Get-MissingPackages
        if ($StillMissing.Count -gt 0) {
            Write-Host "[!] Packages still failing to import after install: $($StillMissing -join ' ')" -ForegroundColor Red
            exit 1
        }
        Write-Host "[+] Missing packages installed and verified." -ForegroundColor Green
    } else {
        Write-Host "    Install them manually with: $PyExe -m pip install $pkgList" -ForegroundColor Yellow
        exit 1
    }
} else {
    Write-Host "[+] All required Python packages verified." -ForegroundColor Green
}

# 6. Verify expected pipeline scripts exist in $ScriptsDir
foreach ($script in @("run_pipeline.py", "preprocess_labels.py")) {
    if (-not (Test-Path (Join-Path $ScriptsDir $script))) {
        Write-Host "[!] Missing $script in $ScriptsDir" -ForegroundColor Red
        exit 1
    }
}

Set-Location $ScriptsDir
New-Item -ItemType Directory -Force -Path $TracesDir, $OutDir | Out-Null

# 7. Run 190-run ETW telemetry batch (--resume safe)
Write-Host "`n=== 1. Running ETW Telemetry Batch (--resume) ===" -ForegroundColor Cyan
& $PyExe run_pipeline.py --out-dir $TracesDir --resume
if ($LASTEXITCODE -ne 0) { throw "run_pipeline.py failed with exit code $LASTEXITCODE" }

# 8. Preprocess & label telemetry traces
Write-Host "`n=== 2. Preprocessing & Labeling Traces ===" -ForegroundColor Cyan
& $PyExe preprocess_labels.py `
    --traces-dir $TracesDir `
    --out-dir $OutDir `
    --benign-holdout-per-variant $BenignHoldoutPerVariant
if ($LASTEXITCODE -ne 0) { throw "preprocess_labels.py failed with exit code $LASTEXITCODE" }

# 9. Stage clean handoff bundle (no Git)
Write-Host "`n=== 3. Staging Clean Handoff Bundle ===" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path (Join-Path $BundleDir "scripts"), (Join-Path $BundleDir "data\processed_etw") | Out-Null

Copy-Item (Join-Path $ScriptsDir "*.py") (Join-Path $BundleDir "scripts\") -Force
Copy-Item (Join-Path $OutDir "*.csv") (Join-Path $BundleDir "data\processed_etw\") -Force
Copy-Item (Join-Path $OutDir "triage_summary.json") (Join-Path $BundleDir "data\processed_etw\") -Force

Write-Host "`n=== 4. Bundle Summary ===" -ForegroundColor Green
Get-ChildItem $BundleDir -Recurse -File |
    Sort-Object Length -Descending |
    Select-Object FullName, @{N="MB";E={[math]::Round($_.Length / 1MB, 2)}}

Write-Host "`n[+] Done! Ready at: $BundleDir" -ForegroundColor Green
