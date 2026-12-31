param(
    [switch]$Shadow,
    [switch]$SkipHooksJson
)

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
$InstallDir = Join-Path $env:USERPROFILE '.gemini\config\agy-guard'
$HooksJsonPath = Join-Path $env:USERPROFILE '.gemini\config\hooks.json'
$BinPath = Join-Path $InstallDir 'agy-guard.exe'
$PolicyPath = Join-Path $InstallDir 'policy.yaml'

Write-Host "[1/4] Building agy-guard.exe from $RepoRoot ..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# Stop running daemon and any orphaned agy-guard instances + their codex app-server children before replacing binary
if (Test-Path $BinPath) {
    try { & $BinPath stop | Out-Null } catch {}
    Start-Sleep -Milliseconds 300
}
Get-Process -Name agy-guard -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
try {
    # Clean up any orphaned codex app-server processes launched by prior agy-guard daemons
    # (strictly matching agy-guard's `-c mcp_servers={} -c features.multi_agent=false` signature, never Codex Desktop).
    Get-CimInstance Win32_Process -Filter "Name='codex.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like '*app-server*' -and $_.CommandLine -like '*mcp_servers={}*' -and $_.CommandLine -like '*features.multi_agent=false*' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
} catch {}
Start-Sleep -Milliseconds 250

Push-Location $RepoRoot
try {
    # Build without `-ldflags="-s -w"` to avoid Windows Defender ML false positives on stripped Go binaries.
    go build -o $BinPath ./cmd/agy-guard
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }
} finally {
    Pop-Location
}
Write-Host "      Built: $BinPath" -ForegroundColor Green

Write-Host "[2/4] Initializing / syncing policy.yaml ..." -ForegroundColor Cyan
if (-not (Test-Path $PolicyPath)) {
    & $BinPath init --sync-ssh
} else {
    & $BinPath ssh sync
}
if ($Shadow) {
    & $BinPath mode shadow
} else {
    & $BinPath mode enforce
}

Write-Host "[3/4] Adding $InstallDir to User PATH (if needed) ..." -ForegroundColor Cyan
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($null -eq $userPath) { $userPath = '' }
if ($userPath -notlike "*$InstallDir*") {
    $newPath = if ($userPath -eq '') { $InstallDir } else { "$userPath;$InstallDir" }
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
    Write-Host "      Added to User PATH (new terminals will pick up agy-guard)." -ForegroundColor Green
} else {
    Write-Host "      Already on User PATH." -ForegroundColor DarkGray
}

if (-not $SkipHooksJson) {
    Write-Host "[4/4] Installing agy-guard hook in $HooksJsonPath ..." -ForegroundColor Cyan
    $hooksObj = @{}
    if (Test-Path $HooksJsonPath) {
        $raw = Get-Content -Raw $HooksJsonPath
        if ($raw.Trim().Length -gt 0) {
            $parsed = $raw | ConvertFrom-Json
            foreach ($p in $parsed.PSObject.Properties) {
                $hooksObj[$p.Name] = $p.Value
            }
        }
    }
    $cmdPrefix = if ($BinPath -match '\s') { "`"$BinPath`"" } else { $BinPath }
    $hooksObj['agy-guard'] = [ordered]@{
        enabled     = $true
        PreToolUse  = @(
            [ordered]@{
                matcher = '*'
                hooks   = @(
                    [ordered]@{
                        type    = 'command'
                        command = "$cmdPrefix hook pre"
                        timeout = 20
                    }
                )
            }
        )
        PostToolUse = @(
            [ordered]@{
                matcher = '*'
                hooks   = @(
                    [ordered]@{
                        type    = 'command'
                        command = "$cmdPrefix hook post"
                        timeout = 5
                    }
                )
            }
        )
    }
    $json = $hooksObj | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($HooksJsonPath, $json + "`n", [System.Text.UTF8Encoding]::new($false))
    Write-Host "      Updated: $HooksJsonPath" -ForegroundColor Green
}

Write-Host ""
Write-Host "Done! agy-guard is installed and active." -ForegroundColor Green
Write-Host "  1. Check status : `"$BinPath`" status"
Write-Host "  2. Inspect logs : `"$BinPath`" tail -f"
Write-Host "  3. Add new SSH  : `"$BinPath`" ssh add my-server --tier dev --shell bash"
Write-Host "  4. Toggle mode  : `"$BinPath`" mode shadow | enforce"
