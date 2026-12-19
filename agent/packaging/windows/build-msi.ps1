<#
.SYNOPSIS
    Builds a reproducible static kavach-agent.exe (or uses a pre-built/signed binary) and packages a silent Windows MSI installer using WiX Toolset v4.
.EXAMPLE
    .\build-msi.ps1 -Version 1.0.0 -Arch amd64
#>
param(
    [string]$Version = "1.0.0",
    [ValidateSet("amd64", "arm64")]
    [string]$Arch = "amd64",
    [string]$OutDir = "..\..\bin",
    [string]$ReleaseKeyID = "",
    [string]$ReleasePublicKeyB64 = "",
    [string]$PrebuiltExe = "",
    [string]$BuildDate = ""
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$AgentRoot = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path
$ResolvedOut = if ([System.IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $ScriptDir $OutDir }
$ResolvedOut = [System.IO.Path]::GetFullPath($ResolvedOut)
New-Item -ItemType Directory -Force -Path $ResolvedOut | Out-Null

$Commit = (& git -C $AgentRoot rev-parse --short HEAD 2>$null)
if (-not $Commit) { $Commit = "dev" }
if (-not $BuildDate) {
    $BuildDate = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
}

$CleanVersion = $Version.TrimStart("v")
$ExePath = if ($PrebuiltExe) { (Resolve-Path $PrebuiltExe).Path } else { Join-Path $ResolvedOut "kavach-agent-$Arch.exe" }

if (-not $PrebuiltExe) {
    $Env:CGO_ENABLED = "0"
    $Env:GOOS = "windows"
    $Env:GOARCH = $Arch
    $LdFlags = "-s -w -buildid= -X github.com/jyotirmoyb/kavach/agent/internal/protocol.AgentVersion=$CleanVersion -X main.buildCommit=$Commit -X main.buildDate=$BuildDate"
    if ($ReleaseKeyID -and $ReleasePublicKeyB64) {
        $LdFlags += " -X github.com/jyotirmoyb/kavach/agent/internal/updater.EmbeddedReleaseKeyID=$ReleaseKeyID -X github.com/jyotirmoyb/kavach/agent/internal/updater.EmbeddedReleasePublicKeyB64=$ReleasePublicKeyB64"
    }

    Write-Host "Building reproducible static kavach-agent.exe ($Arch, v$CleanVersion)..."
    & go -C $AgentRoot build -trimpath -mod=readonly -ldflags="$LdFlags" -o $ExePath ./cmd/kavach-agent
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }
} else {
    Write-Host "Packaging pre-built/signed binary: $ExePath"
}

$WixCmd = Get-Command wix -ErrorAction SilentlyContinue
if (-not $WixCmd) {
    Write-Warning "WiX Toolset v4 CLI ('wix') not found. Install via: dotnet tool install --global wix --version 4.*"
    Write-Host "Static binary ready at: $ExePath"
    exit 0
}

Write-Host "Ensuring WiX Util extension is installed..."
& wix extension add WixToolset.Util.wixext/4.0.5 2>$null | Out-Null

$WixArch = if ($Arch -eq "arm64") { "arm64" } else { "x64" }
$MsiOut = Join-Path $ResolvedOut "kavach-agent-$CleanVersion-$Arch.msi"

Write-Host "Packaging MSI installer: $MsiOut..."
& wix build `
    -arch $WixArch `
    -ext WixToolset.Util.wixext `
    -d ProductVersion=$CleanVersion `
    -d AgentBinaryPath=$ExePath `
    -o $MsiOut `
    (Join-Path $ScriptDir "kavach-agent.wxs")

if ($LASTEXITCODE -ne 0) { throw "wix build failed" }
Write-Host "Successfully built MSI: $MsiOut"
