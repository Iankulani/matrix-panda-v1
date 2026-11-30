<#
.SYNOPSIS
    Bootstrap the Python project on Windows (PowerShell).
.EXAMPLE
    ./install.ps1
    ./install.ps1 -PythonBin py -VenvDir .venv
#>
[CmdletBinding()]
param(
    [string]$PythonBin = "python",
    [string]$VenvDir   = ".venv"
)

$ErrorActionPreference = "Stop"

Write-Host "==> Checking Python ($PythonBin)"
try {
    & $PythonBin --version | Out-Host
} catch {
    throw "Python not found. Install Python 3.10+ and ensure it's on PATH."
}

Write-Host "==> Creating virtual environment in $VenvDir"
& $PythonBin -m venv $VenvDir

$venvPython = Join-Path $VenvDir "Scripts\python.exe"
$venvPip    = Join-Path $VenvDir "Scripts\pip.exe"

if (-not (Test-Path $venvPython)) {
    throw "Virtualenv creation failed: $venvPython not found."
}

Write-Host "==> Upgrading pip"
& $venvPython -m pip install --upgrade pip

Write-Host "==> Installing requirements"
& $venvPip install -r requirements.txt

Write-Host "==> Done. Activate with: .\$VenvDir\Scripts\Activate.ps1"
