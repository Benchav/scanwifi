# Wait for the signed local backend and open Scan WiFi JoshBen in Edge.
param(
    [ValidateSet("install", "app")]
    [string]$Mode = "install"
)

$ErrorActionPreference = "SilentlyContinue"
$baseUrl = "http://127.0.0.1:8765/"
$healthUrl = "http://127.0.0.1:8765/api/health"
$installUrl = "http://127.0.0.1:8765/?instalar=1"
$ready = $false
for ($attempt = 0; $attempt -lt 60; $attempt++) {
    try {
        $health = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 2
        if ($health.status -eq "ok") {
            $ready = $true
            break
        }
    } catch {
        # Backend still starting.
    }
    Start-Sleep -Milliseconds 500
}
if (-not $ready) { exit 1 }

$candidates = @()
if (${env:ProgramFiles(x86)}) {
    $candidates += (Join-Path ${env:ProgramFiles(x86)} "Microsoft\Edge\Application\msedge.exe")
}
if ($env:ProgramFiles) {
    $candidates += (Join-Path $env:ProgramFiles "Microsoft\Edge\Application\msedge.exe")
}
$edge = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1

if ($Mode -eq "app") {
    if ($edge) {
        Start-Process -FilePath $edge -ArgumentList "--app=$baseUrl"
    } else {
        Start-Process $baseUrl
    }
} else {
    if ($edge) {
        Start-Process -FilePath $edge -ArgumentList "--new-window", $installUrl
    } else {
        Start-Process $installUrl
    }
}
exit 0
