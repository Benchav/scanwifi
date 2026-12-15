param(
    [switch]$NoLaunch,
    [string]$InstallRoot = ""
)

$ErrorActionPreference = "Stop"
$AppName = "Scan WiFi JoshBen"
$SourceRoot = $PSScriptRoot
$SourceApp = Join-Path $SourceRoot "app"
if (-not $InstallRoot) {
    $InstallRoot = Join-Path $env:LOCALAPPDATA "ScanWiFiJoshBen"
}
$AppDir = Join-Path $InstallRoot "app"
$RuntimeDir = Join-Path $AppDir "runtime"
$AssetsDir = Join-Path $AppDir "assets"
$Port = 8765
$HealthUrl = "http://127.0.0.1:$Port/api/health"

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

function Test-PortBusy {
    param([int]$PortNumber)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect("127.0.0.1", $PortNumber, $null, $null)
        $completed = $async.AsyncWaitHandle.WaitOne(350, $false)
        if (-not $completed) { return $false }
        $client.EndConnect($async)
        return $true
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Find-Edge {
    $candidates = @()
    if (${env:ProgramFiles(x86)}) {
        $candidates += (Join-Path ${env:ProgramFiles(x86)} "Microsoft\Edge\Application\msedge.exe")
    }
    if ($env:ProgramFiles) {
        $candidates += (Join-Path $env:ProgramFiles "Microsoft\Edge\Application\msedge.exe")
    }
    foreach ($candidate in $candidates) {
        if (Test-Path $candidate) { return $candidate }
    }
    return $null
}

try {
    Write-Host ""
    Write-Host "  Scan WiFi JoshBen - Instalador PWA para Windows 10/11 x64" -ForegroundColor Cyan
    Write-Host "  ----------------------------------------------------------" -ForegroundColor DarkGray
    Write-Host ""

    if (-not [Environment]::Is64BitOperatingSystem) {
        throw "Se requiere Windows 10 u 11 de 64 bits."
    }
    if ([Environment]::OSVersion.Version.Major -lt 10) {
        throw "Se requiere Windows 10 u 11."
    }

    $versionFile = Join-Path $SourceApp "VERSION.txt"
    $sourcePythonW = Join-Path $SourceApp "runtime\pythonw.exe"
    if (-not (Test-Path $versionFile) -or -not (Test-Path $sourcePythonW)) {
        throw "Faltan archivos en instaladorwindows\app. Ejecuta scripts\build_instaladorwindows.ps1."
    }
    $version = (Get-Content -Path $versionFile -TotalCount 1).Trim()

    foreach ($binary in @("python.exe", "pythonw.exe")) {
        $signature = Get-AuthenticodeSignature (Join-Path $SourceApp "runtime\$binary")
        if ($signature.Status -ne "Valid" -or $signature.SignerCertificate.Subject -notmatch "Python Software Foundation") {
            throw "El runtime Python incluido no tiene una firma valida de Python Software Foundation."
        }
    }

    Write-Host "-> Deteniendo instancia anterior (si existe)..." -ForegroundColor Yellow
    Stop-ExistingService
    if (Test-PortBusy -PortNumber $Port) {
        throw "El puerto $Port esta ocupado por otra aplicacion. Cierrala y vuelve a ejecutar el instalador."
    }

    Write-Host "-> Copiando aplicacion en $AppDir" -ForegroundColor Yellow
    New-Item -ItemType Directory -Path $InstallRoot -Force | Out-Null
    if (Test-Path $AppDir) {
        Remove-Item -Path $AppDir -Recurse -Force
    }
    robocopy $SourceApp $AppDir /E /COPY:DAT /R:2 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
    if ($LASTEXITCODE -ge 8) {
        throw "Robocopy fallo al copiar la aplicacion (codigo $LASTEXITCODE)."
    }

    Copy-Item -Path (Join-Path $SourceRoot "desinstalar.ps1") -Destination (Join-Path $InstallRoot "desinstalar.ps1") -Force
    Copy-Item -Path (Join-Path $SourceRoot "LEEME.txt") -Destination (Join-Path $InstallRoot "LEEME.txt") -Force
    $uninstallCmd = "@echo off`r`nchcp 65001 >nul`r`ntitle Desinstalar Scan WiFi JoshBen`r`npowershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File `"%~dp0desinstalar.ps1`" %*`r`n"
    Set-Content -Path (Join-Path $InstallRoot "Desinstalar.cmd") -Value $uninstallCmd -Encoding ASCII

    $shell = New-Object -ComObject WScript.Shell
    $legacyStartupShortcut = Join-Path ([Environment]::GetFolderPath("Startup")) "Scan WiFi JoshBen.lnk"
    if (Test-Path $legacyStartupShortcut) {
        Remove-Item -Path $legacyStartupShortcut -Force -ErrorAction SilentlyContinue
    }

    $startMenuFolder = Join-Path ([Environment]::GetFolderPath("Programs")) "Scan WiFi JoshBen"
    New-Item -ItemType Directory -Path $startMenuFolder -Force | Out-Null
    $edgePath = Find-Edge
    $installUrl = "http://127.0.0.1:$Port/?instalar=1"
    $powershellPath = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
    $openScript = Join-Path $AppDir "pwa-open.ps1"

    $appShortcut = $shell.CreateShortcut((Join-Path $startMenuFolder "Abrir Scan WiFi JoshBen.lnk"))
    $appShortcut.TargetPath = $powershellPath
    $appShortcut.Arguments = "-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$openScript`" -Mode app"
    $appShortcut.WorkingDirectory = $AppDir
    $appShortcut.IconLocation = (Join-Path $AssetsDir "scanwifi.ico") + ",0"
    $appShortcut.Description = "Abrir Scan WiFi JoshBen en una ventana de aplicacion"
    $appShortcut.Save()

    $pwaShortcut = $shell.CreateShortcut((Join-Path $startMenuFolder "Instalar Scan WiFi JoshBen (abrir en Edge).lnk"))
    $pwaShortcut.TargetPath = $powershellPath
    $pwaShortcut.Arguments = "-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$openScript`" -Mode install"
    $pwaShortcut.WorkingDirectory = $AppDir
    $pwaShortcut.IconLocation = (Join-Path $AssetsDir "scanwifi.ico") + ",0"
    $pwaShortcut.Description = "Abrir la pagina de instalacion PWA en Microsoft Edge"
    $pwaShortcut.Save()

    $protocolKey = "HKCU:\Software\Classes\scanwifi"
    New-Item -Path "$protocolKey\shell\open\command" -Force | Out-Null
    Set-Item -Path $protocolKey -Value "URL:Scan WiFi JoshBen Protocol"
    New-ItemProperty -Path $protocolKey -Name "URL Protocol" -Value "" -PropertyType String -Force | Out-Null
    $protocolCommand = "`"$powershellPath`" -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$openScript`" -Mode service -Protocol `"%1`""
    Set-Item -Path "$protocolKey\shell\open\command" -Value $protocolCommand

    $uninstallShortcut = $shell.CreateShortcut((Join-Path $startMenuFolder "Desinstalar Scan WiFi JoshBen.lnk"))
    $uninstallShortcut.TargetPath = Join-Path $InstallRoot "Desinstalar.cmd"
    $uninstallShortcut.WorkingDirectory = $InstallRoot
    $uninstallShortcut.IconLocation = (Join-Path $AssetsDir "scanwifi.ico") + ",0"
    $uninstallShortcut.Description = "Desinstalar Scan WiFi JoshBen"
    $uninstallShortcut.Save()

    $uninstallKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ScanWiFiJoshBen"
    New-Item -Path $uninstallKey -Force | Out-Null
    Set-ItemProperty -Path $uninstallKey -Name DisplayName -Value $AppName
    Set-ItemProperty -Path $uninstallKey -Name DisplayVersion -Value $version
    Set-ItemProperty -Path $uninstallKey -Name Publisher -Value $AppName
    Set-ItemProperty -Path $uninstallKey -Name DisplayIcon -Value ((Join-Path $AssetsDir "scanwifi.ico") + ",0")
    Set-ItemProperty -Path $uninstallKey -Name InstallLocation -Value $InstallRoot
    Set-ItemProperty -Path $uninstallKey -Name UninstallString -Value ("powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File `"$InstallRoot\desinstalar.ps1`"")
    Set-ItemProperty -Path $uninstallKey -Name NoModify -Value 1 -Type DWord
    Set-ItemProperty -Path $uninstallKey -Name NoRepair -Value 1 -Type DWord

    $manifest = @{
        version = $version
        installed_at = (Get-Date).ToString("o")
        install_root = $InstallRoot
        app_dir = $AppDir
        port = $Port
    } | ConvertTo-Json
    Set-Content -Path (Join-Path $InstallRoot "install.json") -Value $manifest -Encoding UTF8

    Write-Host "-> Iniciando servicio local en http://127.0.0.1:$Port" -ForegroundColor Yellow
    Start-Process -FilePath (Join-Path $RuntimeDir "pythonw.exe") `
        -ArgumentList "-m", "scanwifi.desktop", "--no-browser", "--strict-port" `
        -WorkingDirectory $RuntimeDir -WindowStyle Hidden | Out-Null

    $health = $null
    for ($attempt = 0; $attempt -lt 70; $attempt++) {
        try {
            $response = Invoke-RestMethod -Uri $HealthUrl -TimeoutSec 2
            if ($response.status -eq "ok") {
                $health = $response
                break
            }
        } catch {
            # Still starting.
        }
        Start-Sleep -Milliseconds 500
    }
    if (-not $health) {
        $logPath = Join-Path $InstallRoot "logs\app.log"
        $tail = "sin log"
        if (Test-Path $logPath) {
            $tail = (Get-Content -Path $logPath -Tail 8 -ErrorAction SilentlyContinue) -join " | "
        }
        throw "El servicio local no inicio en $HealthUrl. Detalle: $tail"
    }

    Write-Host "-> Servicio local activo (version $($health.version))." -ForegroundColor Green
    Write-Host ""
    Write-Host "  Instalacion completada." -ForegroundColor Green
    Write-Host "  Aplicacion instalada en: $InstallRoot"
    Write-Host "  Datos e historial en:    $(Join-Path $InstallRoot 'data')"
    Write-Host "  Inicio automatico:       desactivado (backend solo bajo demanda)"
    Write-Host ""
    Write-Host "  Edge abre la pestana de instalacion (no es la app instalada): pulsa 'Instalar aplicacion'." -ForegroundColor Cyan
    Write-Host "  Si Edge no muestra el boton, abre: Configuracion del sitio > Aplicaciones > Instalar." -ForegroundColor Cyan
    Write-Host "  Accesos en Inicio > Scan WiFi JoshBen:" -ForegroundColor Cyan
    Write-Host "    - 'Abrir Scan WiFi JoshBen': ventana de app nativa al instante." -ForegroundColor Cyan
    Write-Host "    - 'Instalar Scan WiFi JoshBen (abrir en Edge)': pestana de instalacion PWA." -ForegroundColor Cyan
    Write-Host ""

    if (-not $NoLaunch) {
        if ($edgePath) {
            Start-Process -FilePath $edgePath -ArgumentList "--new-window", $installUrl
        } else {
            Start-Process $installUrl
        }
    }
} catch {
    Write-Host ""
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
