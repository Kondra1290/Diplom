param(
  [switch]$SkipFrontend
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$npmCommand = Get-Command npm.cmd -ErrorAction SilentlyContinue

if (-not $npmCommand) {
  throw 'npm.cmd was not found in PATH. Install the project Node.js version first.'
}

$projects = @(
  [pscustomobject]@{
    Name = 'backend'
    Path = Join-Path $projectRoot 'backend'
  }
)

if (-not $SkipFrontend) {
  $projects += [pscustomobject]@{
    Name = 'frontend'
    Path = Join-Path $projectRoot 'frontend'
  }
}

foreach ($project in $projects) {
  foreach ($manifestName in @('package.json', 'package-lock.json')) {
    $manifestPath = Join-Path $project.Path $manifestName

    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
      throw "Required $($project.Name) manifest was not found: $manifestPath"
    }
  }

  Write-Output "Installing reproducible dependencies for $($project.Name)..."
  Push-Location $project.Path

  try {
    & $npmCommand.Source ci

    if ($LASTEXITCODE -ne 0) {
      throw "npm ci failed for $($project.Name) with exit code $LASTEXITCODE."
    }
  } finally {
    Pop-Location
  }
}

Write-Output 'Project dependencies are installed.'
