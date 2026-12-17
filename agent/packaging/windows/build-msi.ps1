<#
.SYNOPSIS
    Builds a single static kavach-agent.exe and packages it into a silent-capable Windows MSI installer using WiX Toolset v4.
.EXAMPLE
    .\build-msi.ps1 -Version 1.0.0 -Arch amd64
#>
param(
    [string]$Version = "1.0.0",
    [ValidateSet("amd64", "arm64")]
    [string]$Arch = "amd64",
    [string]$OutDir = "..\..\bin"
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$AgentRoot = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path
$ResolvedOut = Join-Path $AgentRoot "bin"
New-Item -ItemType Directory -Force -Path $ResolvedOut | Out-Null

$Commit = (& git -C $AgentRoot rev-parse --short HEAD 2>$null)
if (-not $Commit) { $Commit = "dev" }
$BuildDate = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

$ExePath = Join-Path $ResolvedOut "kavach-agent-$Arch.exe"
$Env:CGO_ENABLED = "0"
$Env:GOOS = "windows"
$Env:GOARCH = $Arch

Write-Host "Building static kavach-agent.exe ($Arch)..."
& go -C $AgentRoot build -trimpath -ldflags="-s -w -X main.buildCommit=$Commit -X main.buildDate=$BuildDate" -o $ExePath ./cmd/kavach-agent
if ($LASTEXITCODE -ne 0) { throw "go build failed" }

$WixCmd = Get-Command wix -ErrorAction SilentlyContinue
if (-not $WixCmd) {
    Write-Warning "WiX Toolset v4 CLI ('wix') not found. Install via: dotnet tool install --global wix --version 4.*"
    Write-Host "Static binary built at: $ExePath"
    exit 0
}

Write-Host "Ensuring WiX Util extension is installed..."
& wix extension add WixToolset.Util.wixext/4.0.5 2>$null | Out-Null

$WixArch = if ($Arch -eq "arm64") { "arm64" } else { "x64" }
$MsiOut = Join-Path $ResolvedOut "kavach-agent-$Version-$Arch.msi"

Write-Host "Packaging MSI installer: $MsiOut..."
& wix build `
    -arch $WixArch `
    -ext WixToolset.Util.wixext `
    -d ProductVersion=$Version `
    -d AgentBinaryPath=$ExePath `
    -o $MsiOut `
    (Join-Path $ScriptDir "kavach-agent.wxs")

if ($LASTEXITCODE -ne 0) { throw "wix build failed" }
Write-Host "Successfully built MSI: $MsiOut"
