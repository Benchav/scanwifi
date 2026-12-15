param(
    [switch]$Force,
    [switch]$RemoveData,
    [string]$InstallRoot = ""
)

$ErrorActionPreference = "Stop"
if (-not $InstallRoot) {
    $InstallRoot = Join-Path $env:LOCALAPPDATA "ScanWiFiJoshBen"
}
$AppDir = Join-Path $InstallRoot "app"
$DataDir = Join-Path $InstallRoot "data"

function Stop-ExistingService {
    $processes = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -match '^pythonw?\.exe$' -and $_.ExecutablePath -and (
            $_.ExecutablePath.StartsWith($AppDir, [System.StringComparison]::OrdinalIgnoreCase) -or
            ($_.CommandLine -match 'scanwifi\.desktop' -and $_.ExecutablePath.StartsWith($InstallRoot, [System.StringComparison]::OrdinalIgnoreCase))
        )
    }
    if ($processes) {
        foreach ($item in $processes) {
            Stop-Process -Id $item.ProcessId -Force -ErrorAction SilentlyContinue
        }
        Start-Sleep -Milliseconds 900
    }
}

try {
    Write-Host ""
    Write-Host "  Scan WiFi JoshBen - Desinstalador" -ForegroundColor Cyan
    Write-Host "  ---------------------------------" -ForegroundColor DarkGray
    Write-Host ""

    if (-not $Force) {
        $hasData = (Test-Path $DataDir) -or (Test-Path (Join-Path $InstallRoot "logs"))
        if ($hasData) {
            $answer = Read-Host "Deseas eliminar tambien el historial y los datos locales? (s/N)"
            if ($answer -match '^[sSyY]') {
                $RemoveData = $true
            }
        }
    }

    Write-Host "-> Deteniendo servicio local..." -ForegroundColor Yellow
    Stop-ExistingService

    $startupShortcut = Join-Path ([Environment]::GetFolderPath("Startup")) "Scan WiFi JoshBen.lnk"
    if (Test-Path $startupShortcut) {
        Remove-Item -Path $startupShortcut -Force -ErrorAction SilentlyContinue
    }

    $startMenuFolder = Join-Path ([Environment]::GetFolderPath("Programs")) "Scan WiFi JoshBen"
    if (Test-Path $startMenuFolder) {
        Remove-Item -Path $startMenuFolder -Recurse -Force -ErrorAction SilentlyContinue
    }

    $uninstallKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ScanWiFiJoshBen"
    if (Test-Path $uninstallKey) {
        Remove-Item -Path $uninstallKey -Recurse -Force -ErrorAction SilentlyContinue
    }

    $protocolKey = "HKCU:\Software\Classes\scanwifi"
    if (Test-Path $protocolKey) {
        Remove-Item -Path $protocolKey -Recurse -Force -ErrorAction SilentlyContinue
    }

    foreach ($name in @("app", "install.json", "Desinstalar.cmd", "LEEME.txt", "instance.json")) {
        $path = Join-Path $InstallRoot $name
        if (Test-Path $path) {
            Remove-Item -Path $path -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    $currentScript = $MyInvocation.MyCommand.Path
    if ($RemoveData) {
        if (Test-Path $InstallRoot) {
            Remove-Item -Path $InstallRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
        Write-Host "-> Historial y datos locales eliminados." -ForegroundColor Yellow
    } else {
        if ($currentScript -and (Test-Path $currentScript)) {
            if ($currentScript.StartsWith($InstallRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
                Remove-Item -Path $currentScript -Force -ErrorAction SilentlyContinue
            }
        }
        if (Test-Path $DataDir) {
            Write-Host "-> Historial y datos locales conservados en $DataDir" -ForegroundColor Yellow
        }
        if (Test-Path $InstallRoot) {
            $leftovers = @(Get-ChildItem -Path $InstallRoot -Force -ErrorAction SilentlyContinue)
            if ($leftovers.Count -eq 0) {
                Remove-Item -Path $InstallRoot -Force -ErrorAction SilentlyContinue
            }
        }
    }

    Write-Host "-> Desinstalacion completada." -ForegroundColor Green
    Write-Host "   Si instalaste la PWA en Microsoft Edge, quitala desde edge://apps" -ForegroundColor Cyan
    Write-Host "   o desde Configuracion de Windows > Aplicaciones > Scan WiFi JoshBen." -ForegroundColor Cyan
} catch {
    Write-Host ""
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
