param(
    [string]$PythonExe = "",
    [switch]$SkipFrontend,
    [switch]$SkipIcons,
    [switch]$SkipInstaller,
    [switch]$SkipMsi,
    [string]$CertificateThumbprint = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $PythonExe) {
    $venvPython = Join-Path $root ".venv\Scripts\python.exe"
    if (Test-Path $venvPython) {
        $PythonExe = $venvPython
    } else {
        $PythonExe = "python"
    }
}

$versionMatch = Select-String -Path "src\scanwifi\__init__.py" -Pattern '__version__ = "([^"]+)"'
if (-not $versionMatch) { throw "No se pudo leer la version de scanwifi." }
$version = $versionMatch.Matches[0].Groups[1].Value

$targetDir = Join-Path $root "instaladorwindows"
$appDir = Join-Path $targetDir "app"
$runtimeDir = Join-Path $appDir "runtime"
$sitePackages = Join-Path $runtimeDir "Lib\site-packages"
$cacheDir = Join-Path $root "build\cache"
$pyVersion = "3.12.10"
$pyZipName = "python-$pyVersion-embed-amd64.zip"
$pyUrl = "https://www.python.org/ftp/python/$pyVersion/$pyZipName"
$pySha256 = "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3"
$pyZip = Join-Path $cacheDir $pyZipName

Write-Host "==> Scan WiFi JoshBen $version - Instalador PWA Windows" -ForegroundColor Cyan

if (-not $SkipFrontend) {
    Write-Host "==> Compilando frontend PWA" -ForegroundColor Cyan
    Push-Location (Join-Path $root "frontend")
    try {
        if (Test-Path "package-lock.json") {
            & npm ci --no-audit --no-fund
        } else {
            & npm install --no-audit --no-fund
        }
        if ($LASTEXITCODE -ne 0) { throw "Fallo npm install." }
        & npm run build
        if ($LASTEXITCODE -ne 0) { throw "Fallo npm run build." }
    } finally {
        Pop-Location
    }
}

if (-not $SkipIcons) {
    Write-Host "==> Generando iconos PWA" -ForegroundColor Cyan
    & $PythonExe "scripts\generate_pwa_icons.py"
    if ($LASTEXITCODE -ne 0) { throw "Fallo la generacion de iconos PWA." }
}

Write-Host "==> Preparando carpeta instaladorwindows\app" -ForegroundColor Cyan
if (-not (Test-Path $targetDir)) {
    throw "No existe la carpeta instaladorwindows con sus scripts."
}
New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
if (Test-Path $appDir) { Remove-Item -Recurse -Force $appDir }
New-Item -ItemType Directory -Path $runtimeDir -Force | Out-Null

Write-Host "==> Obteniendo Python $pyVersion embeddable x64 oficial" -ForegroundColor Cyan
$needDownload = $true
if (Test-Path $pyZip) {
    $existingHash = (Get-FileHash -Path $pyZip -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($existingHash -eq $pySha256) { $needDownload = $false }
}
if ($needDownload) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $pyUrl -OutFile $pyZip -UseBasicParsing
}
$downloadHash = (Get-FileHash -Path $pyZip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($downloadHash -ne $pySha256) {
    throw "Hash SHA-256 inesperado para $pyZipName. Descarga abortada."
}
Write-Host "    SHA-256 verificado: $downloadHash"
Expand-Archive -Path $pyZip -DestinationPath $runtimeDir -Force

foreach ($binary in @("python.exe", "pythonw.exe")) {
    $binaryPath = Join-Path $runtimeDir $binary
    if (-not (Test-Path $binaryPath)) { throw "Falta $binary en el runtime embebido." }
    $signature = Get-AuthenticodeSignature $binaryPath
    if ($signature.Status -ne "Valid" -or $signature.SignerCertificate.Subject -notmatch "Python Software Foundation") {
        throw "La firma de $binary no es valida o no pertenece a Python Software Foundation."
    }
    Write-Host "    $binary firmado por Python Software Foundation (OK)"
}

$pthPath = Join-Path $runtimeDir "python312._pth"
@("python312.zip", ".", "Lib\site-packages", "import site") | Set-Content -Path $pthPath -Encoding ASCII

Write-Host "==> Instalando dependencias para CPython 3.12 x64" -ForegroundColor Cyan
New-Item -ItemType Directory -Path $sitePackages -Force | Out-Null
$deps = @(
    "typer>=0.12.0",
    "rich>=13.7.0",
    "pydantic>=2.7.0",
    "httpx>=0.27.0",
    "psutil>=5.9.0",
    "zeroconf>=0.132.0",
    "segno>=1.6.0",
    "fastapi>=0.115.0",
    "uvicorn>=0.30.0",
    "pystray>=0.19",
    "pillow>=10"
)
& $PythonExe -m pip install --disable-pip-version-check --quiet --no-compile --upgrade `
    --target $sitePackages `
    --platform win_amd64 --python-version 3.12 --implementation cp --abi cp312 --only-binary=:all: @deps
if ($LASTEXITCODE -ne 0) { throw "No se pudieron instalar las dependencias del runtime PWA." }
# No distribuir lanzadores de consola sin firmar creados por pip en site-packages\bin.
$pipBinDir = Join-Path $sitePackages "bin"
if (Test-Path $pipBinDir) { Remove-Item -Recurse -Force $pipBinDir }

# Smart App Control puede bloquear las extensiones .pyd sin firmar de zeroconf.
# El paquete incluye respaldo Python puro; eliminamos los .pyd para usar ese respaldo.
$zeroconfDir = Join-Path $sitePackages "zeroconf"
if (Test-Path $zeroconfDir) {
    Get-ChildItem -Path $zeroconfDir -Recurse -Filter "*.pyd" | Remove-Item -Force
}

Write-Host "==> Copiando backend scanwifi" -ForegroundColor Cyan
$pkgSource = Join-Path $root "src\scanwifi"
$pkgDest = Join-Path $sitePackages "scanwifi"
if (-not (Test-Path $pkgSource)) { throw "No existe src\scanwifi." }
New-Item -ItemType Directory -Path $pkgDest -Force | Out-Null
Copy-Item -Path (Join-Path $pkgSource "*") -Destination $pkgDest -Recurse -Force
Get-ChildItem -Path $pkgDest -Recurse -Directory -Filter "__pycache__" -ErrorAction SilentlyContinue |
    Remove-Item -Recurse -Force
Get-ChildItem -Path $pkgDest -Recurse -File -Include "*.pyc", "*.pyo" -ErrorAction SilentlyContinue |
    Remove-Item -Force
Get-ChildItem -Path $sitePackages -Recurse -Directory -Filter "__pycache__" -ErrorAction SilentlyContinue |
    Remove-Item -Recurse -Force

$assetsDir = Join-Path $appDir "assets"
New-Item -ItemType Directory -Path $assetsDir -Force | Out-Null
$iconSource = Join-Path $root "packaging\windows\scanwifi.ico"
if (-not (Test-Path $iconSource)) { throw "No existe packaging\windows\scanwifi.ico." }
Copy-Item -Path $iconSource -Destination (Join-Path $assetsDir "scanwifi.ico") -Force
foreach ($helper in @("pwa-open.ps1", "pwa-stop.ps1")) {
    $helperSource = Join-Path $root "packaging\windows\$helper"
    if (-not (Test-Path $helperSource)) { throw "No existe packaging\windows\$helper." }
    Copy-Item -Path $helperSource -Destination (Join-Path $appDir $helper) -Force
}

@(
    $version,
    "Python $pyVersion x64 (embeddable oficial)",
    "Generado: $(Get-Date -Format o)"
) | Set-Content -Path (Join-Path $appDir "VERSION.txt") -Encoding UTF8

Write-Host "==> Verificando runtime y modulos (incluida carga bajo Smart App Control)" -ForegroundColor Cyan
$runtimePython = Join-Path $runtimeDir "python.exe"
& $runtimePython -c "import scanwifi, scanwifi.desktop, scanwifi.web.app, fastapi, uvicorn, pystray, PIL.Image, zeroconf, psutil, segno, httpx, ssl; from scanwifi.desktop import _resource_icon_path; icon = _resource_icon_path(); assert icon.is_file(), icon; PIL.Image.open(icon).verify(); ssl.create_default_context(); print('runtime-ok', scanwifi.__version__, 'icon-ok', icon)"
if ($LASTEXITCODE -ne 0) { throw "El runtime PWA no pudo importar todos los modulos requeridos o falta el icono." }

Write-Host "==> Comprobando scripts del instalador" -ForegroundColor Cyan
foreach ($required in @("Instalar-ScanWiFi.cmd", "Desinstalar-ScanWiFi.cmd", "instalar.ps1", "desinstalar.ps1", "LEEME.txt")) {
    if (-not (Test-Path (Join-Path $targetDir $required))) {
        throw "Falta $required en instaladorwindows."
    }
}

$exePath = Join-Path $targetDir "exe\ScanWiFiJoshBen-Setup-$version.exe"
if ($SkipInstaller) {
    Write-Host "==> Instalador .exe omitido por parametro -SkipInstaller" -ForegroundColor Yellow
} else {
    Write-Host "==> Compilando instalador unico .exe con Inno Setup" -ForegroundColor Cyan
    $isccCandidates = @()
    $isccCommand = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
    if ($isccCommand) { $isccCandidates += $isccCommand.Source }
    $isccCandidates += @(
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6\ISCC.exe"),
        (Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe")
    )
    $iscc = $isccCandidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
    if (-not $iscc) { throw "Inno Setup 6 (ISCC.exe) no esta instalado. Instala Inno Setup y vuelve a ejecutar el script." }
    New-Item -ItemType Directory -Path (Split-Path -Parent $exePath) -Force | Out-Null
    Remove-Item -Path $exePath -Force -ErrorAction SilentlyContinue
    & $iscc "/DMyAppVersion=$version" "/DMyAppVersionNumeric=$version.0" "packaging\windows\ScanWiFiJoshBen-PWA.iss"
    if ($LASTEXITCODE -ne 0) { throw "Fallo Inno Setup al compilar el instalador PWA." }
    if (-not (Test-Path $exePath)) { throw "No se encontro el instalador generado en $exePath." }
    if ($CertificateThumbprint) {
        $certificate = Get-Item "Cert:\CurrentUser\My\$CertificateThumbprint" -ErrorAction SilentlyContinue
        if (-not $certificate) { throw "No se encontro el certificado $CertificateThumbprint en Cert:\CurrentUser\My." }
        $signParams = @{
            FilePath = $exePath
            Certificate = $certificate
            HashAlgorithm = "SHA256"
        }
        if ($TimestampUrl) { $signParams.TimestampServer = $TimestampUrl }
        $signature = Set-AuthenticodeSignature @signParams
        if ($signature.Status -ne "Valid") {
            throw "Fallo la firma del instalador: $($signature.Status) - $($signature.StatusMessage)"
        }
        Write-Host "    Instalador firmado: $($certificate.Subject)"
    } else {
        Write-Host "    Firma omitida: el instalador exterior no esta firmado. Smart App Control puede bloquearlo en algunos equipos." -ForegroundColor Yellow
    }
    $exeHash = (Get-FileHash -Path $exePath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "    Instalador .exe: $exePath"
    Write-Host "    SHA-256: $exeHash"
}

$msiPath = Join-Path $targetDir "msi\ScanWiFiJoshBen-Setup-$version.msi"
if ($SkipMsi) {
    Write-Host "==> Instalador .msi omitido por parametro -SkipMsi" -ForegroundColor Yellow
} else {
    Write-Host "==> Compilando instalador unico .msi compatible con Smart App Control" -ForegroundColor Cyan
    $wixUrl = "https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip"
    $wixSha256 = "6ac824e1642d6f7277d0ed7ea09411a508f6116ba6fae0aa5f2c7daa2ff43d31"
    $wixToolsDir = Join-Path $cacheDir "wix314"
    $wixZip = Join-Path $cacheDir "wix314-binaries.zip"
    $needWix = -not (Test-Path (Join-Path $wixToolsDir "candle.exe"))
    if (-not $needWix) {
        $needWix = -not (Test-Path (Join-Path $wixToolsDir "light.exe")) -or -not (Test-Path (Join-Path $wixToolsDir "heat.exe"))
    }
    if ($needWix) {
        New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
        $downloadWix = $true
        if (Test-Path $wixZip) {
            if ((Get-FileHash $wixZip -Algorithm SHA256).Hash.ToLowerInvariant() -eq $wixSha256) {
                $downloadWix = $false
            }
        }
        if ($downloadWix) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $wixUrl -OutFile $wixZip -UseBasicParsing
        }
        if ((Get-FileHash $wixZip -Algorithm SHA256).Hash.ToLowerInvariant() -ne $wixSha256) {
            throw "Hash SHA-256 inesperado para WiX Toolset."
        }
        if (Test-Path $wixToolsDir) { Remove-Item -Recurse -Force $wixToolsDir }
        New-Item -ItemType Directory -Path $wixToolsDir -Force | Out-Null
        Expand-Archive -Path $wixZip -DestinationPath $wixToolsDir -Force
    }

    $wixBuildDir = Join-Path $root "build\wix"
    if (Test-Path $wixBuildDir) { Remove-Item -Recurse -Force $wixBuildDir }
    New-Item -ItemType Directory -Path $wixBuildDir -Force | Out-Null

    Write-Host "    Generando lista de archivos con heat.exe"
    & (Join-Path $wixToolsDir "heat.exe") dir $appDir -nologo -sw -cg AppFiles -dr INSTALLDIR -var var.AppSource -gg -g1 -sfrag -srd -out (Join-Path $wixBuildDir "app-files.wxs")
    if ($LASTEXITCODE -ne 0) { throw "Fallo heat.exe al generar la lista de archivos del MSI." }

    $stopScript = @'
$ErrorActionPreference = "SilentlyContinue"
$startupShortcut = Join-Path ([Environment]::GetFolderPath("Startup")) "Scan WiFi JoshBen.lnk"
if (Test-Path $startupShortcut) { Remove-Item -Path $startupShortcut -Force -ErrorAction SilentlyContinue }
$roots = @((Join-Path $env:LOCALAPPDATA "ScanWiFiJoshBen"), (Join-Path $env:LOCALAPPDATA "Programs\ScanWiFiJoshBen"))
$procs = Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath }
foreach ($proc in $procs) {
    foreach ($root in $roots) {
        if ($proc.ExecutablePath.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
            Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
            break
        }
    }
}
Start-Sleep -Milliseconds 700
'@
    $stopCommand = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($stopScript))

    Write-Host "    Compilando MSI con candle.exe y light.exe"
    $appFilesWxs = Join-Path $wixBuildDir "app-files.wxs"
    $appFilesObj = Join-Path $wixBuildDir "app-files.wixobj"
    $mainWxs = Join-Path $root "packaging\windows\ScanWiFiJoshBen-PWA.wxs"
    $mainObj = Join-Path $wixBuildDir "ScanWiFiJoshBen-PWA.wixobj"
    & (Join-Path $wixToolsDir "candle.exe") -nologo -arch x64 "-dAppSource=$appDir" -out $appFilesObj $appFilesWxs
    if ($LASTEXITCODE -ne 0) { throw "Fallo candle.exe al compilar la lista de archivos del MSI." }
    & (Join-Path $wixToolsDir "candle.exe") -nologo -arch x64 `
        "-dWinDir=$root\packaging\windows" "-dMyAppVersion=$version" "-dStopCommand=$stopCommand" `
        -out $mainObj $mainWxs
    if ($LASTEXITCODE -ne 0) { throw "Fallo candle.exe al compilar el MSI." }

    New-Item -ItemType Directory -Path (Split-Path -Parent $msiPath) -Force | Out-Null
    Remove-Item -Path $msiPath -Force -ErrorAction SilentlyContinue
    & (Join-Path $wixToolsDir "light.exe") -nologo -sval -b "$wixBuildDir" -b "$appDir" `
        -out $msiPath $mainObj $appFilesObj
    if ($LASTEXITCODE -ne 0) { throw "Fallo light.exe al enlazar el MSI." }
    if (-not (Test-Path $msiPath)) { throw "No se encontro el instalador MSI en $msiPath." }
    $wixPdb = [System.IO.Path]::ChangeExtension($msiPath, ".wixpdb")
    if (Test-Path $wixPdb) { Remove-Item -Path $wixPdb -Force -ErrorAction SilentlyContinue }
    if ($CertificateThumbprint) {
        $msiCert = Get-Item "Cert:\CurrentUser\My\$CertificateThumbprint" -ErrorAction SilentlyContinue
        if ($msiCert) {
            $msiSignParams = @{ FilePath = $msiPath; Certificate = $msiCert; HashAlgorithm = "SHA256" }
            if ($TimestampUrl) { $msiSignParams.TimestampServer = $TimestampUrl }
            $msiSig = Set-AuthenticodeSignature @msiSignParams
            if ($msiSig.Status -eq "Valid") { Write-Host "    MSI firmado: $($msiCert.Subject)" }
        }
    }
    $msiHash = (Get-FileHash -Path $msiPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "    Instalador .msi: $msiPath"
    Write-Host "    SHA-256: $msiHash"
}

$sizeMb = [math]::Round((Get-ChildItem $targetDir -Recurse -File | Measure-Object Length -Sum).Sum / 1MB, 1)
Write-Host ""
Write-Host "Instalador PWA listo en: $targetDir ($sizeMb MB)" -ForegroundColor Green
Write-Host "Ejecuta: $targetDir\Instalar-ScanWiFi.cmd"
if (Test-Path $exePath) { Write-Host "Comparte el .exe (equipos sin Smart App Control): $exePath" }
if (Test-Path $msiPath) { Write-Host "Instala en este PC (Smart App Control): $msiPath" }
