# Stop any Scan WiFi JoshBen service installed in the standard per-user locations.
$ErrorActionPreference = "SilentlyContinue"
$startupShortcut = Join-Path ([Environment]::GetFolderPath("Startup")) "Scan WiFi JoshBen.lnk"
if (Test-Path $startupShortcut) {
    Remove-Item -Path $startupShortcut -Force -ErrorAction SilentlyContinue
}
$roots = @(
    (Join-Path $env:LOCALAPPDATA "ScanWiFiJoshBen"),
    (Join-Path $env:LOCALAPPDATA "Programs\ScanWiFiJoshBen")
)
$processes = Get-CimInstance Win32_Process | Where-Object {
    if (-not $_.ExecutablePath) { return $false }
    foreach ($root in $roots) {
        if ($_.ExecutablePath.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}
if ($processes) {
    foreach ($item in $processes) {
        Stop-Process -Id $item.ProcessId -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 900
}
exit 0
