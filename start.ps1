$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

$localVenv = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$parentVenv = Join-Path (Split-Path $PSScriptRoot -Parent) '.venv\Scripts\python.exe'

if (Test-Path -LiteralPath $localVenv) {
    & $localVenv (Join-Path $PSScriptRoot 'main.py') @args
} elseif (Test-Path -LiteralPath $parentVenv) {
    & $parentVenv (Join-Path $PSScriptRoot 'main.py') @args
} else {
    python -m venv .venv
    & $localVenv -m pip install -r (Join-Path $PSScriptRoot 'requirements.txt')
    & $localVenv (Join-Path $PSScriptRoot 'main.py') @args
}
