$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot

$localVenv = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$parentVenv = Join-Path (Split-Path $PSScriptRoot -Parent) '.venv\Scripts\python.exe'
$python = if (Test-Path -LiteralPath $localVenv) { $localVenv } elseif (Test-Path -LiteralPath $parentVenv) { $parentVenv } else { throw 'Python virtual environment not found.' }

& $python -m PyInstaller --noconfirm --clean --windowed --onedir `
    --name ThreatDetector `
    --hidden-import sklearn.utils._typedefs `
    --hidden-import sklearn.neighbors._partition_nodes `
    --exclude-module PySide6.QtWebEngineCore `
    --exclude-module PySide6.QtWebEngineWidgets `
    --exclude-module PySide6.QtWebEngineQuick `
    --exclude-module PySide6.QtPdf `
    --exclude-module PySide6.Qt3DCore `
    --exclude-module PySide6.Qt3DRender `
    --exclude-module PySide6.QtMultimedia `
    main.py

if ($LASTEXITCODE -ne 0) { throw 'PyInstaller build failed.' }

$distApp = Join-Path $PSScriptRoot 'dist\ThreatDetector'
$releaseDir = Join-Path $PSScriptRoot 'releases'
New-Item -ItemType Directory -Force -Path $releaseDir | Out-Null

@'
AI-Based Cybersecurity Threat Detector (Portable Edition)
=========================================================

How to run on any Windows 64-bit PC (no Python installation needed):
1. Extract the entire ZIP folder.
2. Double-click ThreatDetector.exe.
3. All models, SQLite history, and sample datasets are stored locally in app_data\.
'@ | Set-Content -Encoding utf8 (Join-Path $distApp 'README-PORTABLE.txt')

$zipPath = Join-Path $releaseDir 'ThreatDetector-Portable-Windows-x64.zip'
& $python -c "import shutil; shutil.make_archive(r'$($zipPath -replace '\.zip$','')', 'zip', r'$(Join-Path $PSScriptRoot 'dist')', 'ThreatDetector')"
if ($LASTEXITCODE -ne 0) { throw 'ZIP creation failed.' }
Write-Host "Portable package created at: $zipPath"
