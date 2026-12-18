<#
.SYNOPSIS
Runs the zero-token Git/PR security scanner and optional <350-token PR brief compactor.

.DESCRIPTION
Executes scripts/secret_pii_scanner.py against a target file, directory, or staged git diff,
and optionally generates a compact AI PR review brief using scripts/pr_brief_compactor.ts.

.PARAMETER InputPath
File or directory to scan. Defaults to templates/sample-risky-changes.diff.

.PARAMETER PolicyPath
Path to guard-policy.json. Defaults to templates/guard-policy.json.

.PARAMETER Staged
Scan currently staged git changes instead of InputPath.

.EXAMPLE
.\scripts\Invoke-SecurityGuard.ps1 -InputPath .\templates\sample-risky-changes.diff
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$InputPath = "",

    [Parameter(Mandatory = $false)]
    [string]$PolicyPath = "",

    [Parameter(Mandatory = $false)]
    [switch]$Staged
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir

if ([string]::IsNullOrWhiteSpace($InputPath)) {
    $InputPath = Join-Path $RepoRoot "templates\sample-risky-changes.diff"
}
if ([string]::IsNullOrWhiteSpace($PolicyPath)) {
    $PolicyPath = Join-Path $RepoRoot "templates\guard-policy.json"
}

$ScannerScript = Join-Path $ScriptDir "secret_pii_scanner.py"
$CompactorScript = Join-Path $ScriptDir "pr_brief_compactor.ts"

$PythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $PythonCmd) {
    $PythonCmd = Get-Command python3 -ErrorAction SilentlyContinue
}
if (-not $PythonCmd) {
    throw "Python 3.12+ is required to run secret_pii_scanner.py."
}

Write-Host "[1/2] Running zero-token secret, PII & OWASP scanner..."
if ($Staged) {
    & $PythonCmd.Source $ScannerScript --staged --policy $PolicyPath
} else {
    & $PythonCmd.Source $ScannerScript --input $InputPath --policy $PolicyPath
}
$ScanExit = $LASTEXITCODE

$NodeCmd = Get-Command node -ErrorAction SilentlyContinue
if ($NodeCmd) {
    Write-Host "[2/2] Generating <350-token AI PR Review Brief..."
    if ($Staged) {
        & $NodeCmd.Source $CompactorScript --staged
    } else {
        & $NodeCmd.Source $CompactorScript --input $InputPath
    }
} else {
    Write-Warning "Node.js not found; skipping PR brief compaction."
}

exit $ScanExit
