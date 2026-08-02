param(
  [switch]$NoRestore
)

$ErrorActionPreference = 'Stop'

function Resolve-RepoRoot {
  param([string]$scriptRoot)

  try {
    $top = (& git -C $scriptRoot rev-parse --show-toplevel 2>$null)
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($top)) {
      return $top.Trim()
    }
  }
  catch {}

  return (Split-Path -Parent $scriptRoot)
}

$repo = Resolve-RepoRoot -scriptRoot $PSScriptRoot

function Step([string]$msg) {
  Write-Host ""
  Write-Host ("==> " + $msg) -ForegroundColor Cyan
}

Push-Location $repo
try {
  Step "SDK"
  & dotnet --version

  Step "Build WinUI"
  $winuiProj = Join-Path $repo 'NetworkScanner.WinUIPrototype\NetworkScanner.WinUIPrototype.csproj'
  if ($NoRestore) { & dotnet build $winuiProj --no-restore } else { & dotnet build $winuiProj }
  $winuiCode = [int]$LASTEXITCODE
  if ($winuiCode -ne 0) {
    Write-Host "WinUI build failed. Stopping release-safe script." -ForegroundColor Red
    exit $winuiCode
  }

  Step "Release-safe build complete"
  Write-Host "WinUI build passed." -ForegroundColor Green
  exit 0
}
finally {
  Pop-Location
}
