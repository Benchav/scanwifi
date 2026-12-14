$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvPython = Join-Path $ScriptDir ".venv\Scripts\python.exe"

if (Test-Path $VenvPython) {
    & $VenvPython -m scanwifi ui @args
    exit $LASTEXITCODE
}

python -m scanwifi ui @args
exit $LASTEXITCODE
