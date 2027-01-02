# EchoGraph Windows app build script (run from repo root):
#   powershell -ExecutionPolicy Bypass -File control-panel/desktop/build.ps1
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..\..")
Write-Host "==> Building EchoGraph.exe with PyInstaller..."
python -m PyInstaller control-panel/desktop/echograph.spec --noconfirm --distpath control-panel/dist --workpath control-panel/build
if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed" }
$iscc = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if ($iscc) {
    Write-Host "==> Building installer with Inno Setup..."
    & $iscc.Source "control-panel/desktop/echograph.iss"
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup build failed" }
    Write-Host "Installer: control-panel/dist/EchoGraph-Setup-1.0.0.exe"
} else {
    Write-Warning "ISCC.exe (Inno Setup) not found on PATH. The portable app is ready at control-panel/dist/EchoGraph/ — install Inno Setup from https://jrsoftware.org/isdl.php and re-run to produce the Setup.exe installer."
}
Write-Host "Done. Portable app: control-panel/dist/EchoGraph/EchoGraph.exe"