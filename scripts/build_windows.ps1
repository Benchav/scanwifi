param(
    [string]$PythonExe = "",
    [switch]$SkipFrontend,
    [switch]$SkipInstaller,
    [string]$CertificateThumbprint = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Invoke-CodeSign {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not $CertificateThumbprint) {
        return
    }
    $certificate = Get-Item "Cert:\CurrentUser\My\$CertificateThumbprint" -ErrorAction SilentlyContinue
    if (-not $certificate) {
        throw "No se encontro el certificado $CertificateThumbprint en Cert:\CurrentUser\My."
    }
    Write-Host "==> Firmando $(Split-Path -Leaf $Path)" -ForegroundColor Cyan
    $signParams = @{
        FilePath = $Path
        Certificate = $certificate
        HashAlgorithm = "SHA256"
    }
    if ($TimestampUrl) {
        $signParams.TimestampServer = $TimestampUrl
    }
    $result = Set-AuthenticodeSignature @signParams
    if ($result.Status -ne "Valid") {
        throw "Fallo la firma de ${Path}: $($result.Status) - $($result.StatusMessage)"
    }
}

if (-not $PythonExe) {
    $venvPython = Join-Path $root ".venv\Scripts\python.exe"
    if (Test-Path $venvPython) {
        $PythonExe = $venvPython
    } else {
        $PythonExe = "python"
    }
}

Write-Host "==> Verificando herramientas de empaquetado" -ForegroundColor Cyan
& $PythonExe -c "import PyInstaller, pystray, PIL"
if ($LASTEXITCODE -ne 0) {
    Write-Host "Instalando dependencias [windows]..." -ForegroundColor Yellow
    & $PythonExe -m pip install -e ".[windows]"
    if ($LASTEXITCODE -ne 0) { throw "No se pudieron instalar las dependencias de Windows." }
}

if (-not $SkipFrontend) {
    Write-Host "==> Compilando frontend React" -ForegroundColor Cyan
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

Write-Host "==> Generando icono" -ForegroundColor Cyan
& $PythonExe "packaging\windows\generate_icon.py"
if ($LASTEXITCODE -ne 0) { throw "Fallo la generacion del icono." }

$version = (& $PythonExe -c "import scanwifi; print(scanwifi.__version__)").Trim()
if (-not $version) { throw "No se pudo obtener la version de scanwifi." }
Write-Host "Version detectada: $version" -ForegroundColor Cyan

Write-Host "==> Limpiando artefactos previos" -ForegroundColor Cyan
Remove-Item -Recurse -Force "dist\ScanWiFiJoshBen" -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force "build\pyinstaller" -ErrorAction SilentlyContinue
Remove-Item -Force "dist\ScanWiFiJoshBen-Portable-$version.zip" -ErrorAction SilentlyContinue
Remove-Item -Force "dist\ScanWiFiJoshBen-Setup-$version.exe" -ErrorAction SilentlyContinue

Write-Host "==> Ejecutando PyInstaller" -ForegroundColor Cyan
& $PythonExe -m PyInstaller --noconfirm --clean --distpath "dist" --workpath "build\pyinstaller" "packaging\windows\scanwifi.spec"
if ($LASTEXITCODE -ne 0) { throw "Fallo PyInstaller." }

$builtExe = "dist\ScanWiFiJoshBen\ScanWiFiJoshBen.exe"
Invoke-CodeSign -Path $builtExe
if (-not $CertificateThumbprint) {
    Write-Host "==> Firma de codigo omitida (sin -CertificateThumbprint). Smart App Control puede bloquear el ejecutable sin firmar." -ForegroundColor Yellow
}

$portableZip = "dist\ScanWiFiJoshBen-Portable-$version.zip"
Write-Host "==> Creando ZIP portable" -ForegroundColor Cyan
$zipCreated = $false
for ($attempt = 1; $attempt -le 3; $attempt++) {
    Remove-Item -Force $portableZip -ErrorAction SilentlyContinue
    try {
        Compress-Archive -Path "dist\ScanWiFiJoshBen\*" -DestinationPath $portableZip -CompressionLevel Optimal -Force -ErrorAction Stop
        $zipCreated = $true
        break
    } catch {
        if ($attempt -eq 3) { throw }
        Write-Warning "El ZIP portable estaba bloqueado temporalmente (intento $attempt/3): $($_.Exception.Message)"
        Start-Sleep -Seconds 2
    }
}
if (-not $zipCreated) { throw "No se pudo crear el ZIP portable." }

$isccCandidates = @()
$isccCommand = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
if ($isccCommand) { $isccCandidates += $isccCommand.Source }
$isccCandidates += @(
    (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
    (Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6\ISCC.exe"),
    (Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe")
)
$iscc = $isccCandidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1

$setupExe = "dist\ScanWiFiJoshBen-Setup-$version.exe"
if ($SkipInstaller) {
    Write-Host "==> Instalador omitido por parametro -SkipInstaller" -ForegroundColor Yellow
} elseif (-not $iscc) {
    Write-Warning "Inno Setup (ISCC.exe) no esta instalado. Se genero solo el portable ZIP."
    Write-Warning "Instala Inno Setup 6 y vuelve a ejecutar este script para crear el instalador .exe."
} else {
    Write-Host "==> Compilando instalador con Inno Setup" -ForegroundColor Cyan
    & $iscc "/DMyAppVersion=$version" "/DMyAppVersionNumeric=$version.0" "packaging\windows\ScanWiFiJoshBen.iss"
    if ($LASTEXITCODE -ne 0) { throw "Fallo Inno Setup." }
    Invoke-CodeSign -Path $setupExe
}

$artifacts = @()
if (Test-Path $portableZip) { $artifacts += $portableZip }
if (Test-Path $setupExe) { $artifacts += $setupExe }
$hashFile = "dist\SHA256SUMS-$version.txt"
if ($artifacts.Count -gt 0) {
    $lines = foreach ($artifact in $artifacts) {
        $hash = (Get-FileHash -Path $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $(Split-Path -Leaf $artifact)"
    }
    $lines | Set-Content -Path $hashFile -Encoding ASCII
}

Write-Host ""
Write-Host "Artefactos generados:" -ForegroundColor Green
Write-Host ("  - " + (Resolve-Path $builtExe).Path)
if (Test-Path $portableZip) { Write-Host ("  - " + (Resolve-Path $portableZip).Path) }
if (Test-Path $setupExe) { Write-Host ("  - " + (Resolve-Path $setupExe).Path) }
if (Test-Path $hashFile) { Write-Host ("  - " + (Resolve-Path $hashFile).Path) }
