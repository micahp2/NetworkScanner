$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot

function Step([string]$msg) {
  Write-Host ""
  Write-Host "==> $msg" -ForegroundColor Cyan
}

function Run([string]$cmd) {
  Write-Host "   $cmd" -ForegroundColor DarkGray
  Invoke-Expression $cmd
}

Step "SDK check"
dotnet --version

Step "Build WinUI"
Run ('dotnet build "' + (Join-Path $repo 'networkscanner.sln') + '"')

Step "Done"
