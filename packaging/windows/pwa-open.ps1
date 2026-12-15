# Wait for the signed local backend (starting it if needed) and open Scan WiFi JoshBen in Edge.
param(
    [ValidateSet("install", "app", "service")]
    [string]$Mode = "install",
    [string]$Protocol = ""
)

$ErrorActionPreference = "SilentlyContinue"
$baseUrl = "http://127.0.0.1:8765/"
$healthUrl = "http://127.0.0.1:8765/api/health"
$installUrl = "http://127.0.0.1:8765/?instalar=1"

function Test-BackendReady {
    try {
        $health = Invoke-RestMethod -Uri $healthUrl -TimeoutSec 2
        return ($health.status -eq "ok")
    } catch {
        return $false
    }
}

$ready = $false
for ($attempt = 0; $attempt -lt 3; $attempt++) {
    if (Test-BackendReady) {
        $ready = $true
        break
    }
    Start-Sleep -Milliseconds 350
}

if (-not $ready) {
    $appDir = $PSScriptRoot
    $runtimeDir = Join-Path $appDir "runtime"
    $pythonw = Join-Path $runtimeDir "pythonw.exe"
    if (Test-Path $pythonw) {
        Start-Process -FilePath $pythonw `
            -ArgumentList "-m", "scanwifi.desktop", "--no-browser", "--strict-port" `
            -WorkingDirectory $runtimeDir -WindowStyle Hidden | Out-Null
        for ($attempt = 0; $attempt -lt 80; $attempt++) {
            if (Test-BackendReady) {
                $ready = $true
                break
            }
            Start-Sleep -Milliseconds 500
        }
    }
}
if (-not $ready) { exit 1 }

# Protocol handler mode: start backend only, never open a browser window.
if ($Mode -eq "service") { exit 0 }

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
