<#
.SYNOPSIS
    Verifiable PowerShell installer for Kavach Endpoint Agent on Windows (amd64 / arm64).
    Downloads the signed MSI + checksums.txt, verifies SHA-256 and Authenticode signature BEFORE installing silently.
.EXAMPLE
    irm https://api.kavach.jyotirmoyb.com/api/v1/agent/downloads/install-ps1 | iex
    .\install.ps1 -Version 1.0.0 -ServerUrl https://api.kavach.jyotirmoyb.com -EnrollmentToken kvt_live_...
#>
[CmdletBinding()]
param(
    [string]$ServerUrl = "",
    [string]$EnrollmentToken = "",
    [string]$Version = "latest",
    [string]$Repo = $(if ($env:KAVACH_AGENT_RELEASE_REPO) { $env:KAVACH_AGENT_RELEASE_REPO } elseif ($env:AGENT_RELEASE_REPO) { $env:AGENT_RELEASE_REPO } else { "JyotirmoyBhowmik/Kavach-" }),
    [string]$BaseUrl = "",
    [string]$ProxyUrl = "",
    [string]$CaBundlePath = "",
    [switch]$EnableWUA,
    [string]$ExpectedSha256 = "",
    [string]$ExpectedChecksumsSha256 = "",
    [switch]$VerifyOnly,
    [switch]$AllowUnsignedForDev
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

$Arch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq [System.Runtime.InteropServices.Architecture]::Arm64) { "arm64" } else { "amd64" }

if ($Version -eq "latest") {
    if ($BaseUrl) {
        throw "-Version is required when using a custom -BaseUrl"
    }
    $Releases = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases" -Headers @{ "User-Agent" = "kavach-install-ps1" }
    $Match = $Releases | Where-Object { $_.tag_name -like "agent-v*" } | Select-Object -First 1
    if (-not $Match) {
        throw "Could not find any agent-v* release; pass -Version explicitly."
    }
    $Tag = $Match.tag_name
} else {
    $Tag = if ($Version.StartsWith("agent-v")) { $Version } elseif ($Version.StartsWith("v")) { "agent-$Version" } else { "agent-v$Version" }
}

$CleanVersion = $Tag -replace '^agent-v', '' -replace '^v', ''
if (-not $BaseUrl) {
    $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
}
$BaseUrl = $BaseUrl.TrimEnd("/")

$MsiName = "kavach-agent-$CleanVersion-$Arch.msi"
$TmpDir = Join-Path ([IO.Path]::GetTempPath()) ("kavach-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ChecksumsPath = Join-Path $TmpDir "checksums.txt"
    $MsiPath = Join-Path $TmpDir $MsiName

    Write-Host "Downloading checksums.txt..."
    Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -OutFile $ChecksumsPath -UseBasicParsing

    if ($ExpectedChecksumsSha256) {
        $ActualSumsHash = (Get-FileHash -Path $ChecksumsPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualSumsHash -ne $ExpectedChecksumsSha256.ToLowerInvariant()) {
            throw "checksums.txt SHA-256 mismatch! Got $ActualSumsHash expected $ExpectedChecksumsSha256"
        }
        Write-Host "Verified checksums.txt SHA-256: $ActualSumsHash"
    }

    $ManifestHash = $null
    foreach ($Line in Get-Content $ChecksumsPath) {
        if ($Line -match "^\s*([a-fA-F0-9]{64})\s+\.?/?$([Regex]::Escape($MsiName))\s*$") {
            $ManifestHash = $Matches[1].ToLowerInvariant()
            break
        }
    }
    if (-not $ManifestHash) {
        throw "$MsiName not found in checksums.txt"
    }
    if ($ExpectedSha256 -and ($ExpectedSha256.ToLowerInvariant() -ne $ManifestHash)) {
        throw "-ExpectedSha256 does not match checksums.txt ($ManifestHash)"
    }

    Write-Host "Downloading $MsiName..."
    Invoke-WebRequest -Uri "$BaseUrl/$MsiName" -OutFile $MsiPath -UseBasicParsing

    $ActualMsiHash = (Get-FileHash -Path $MsiPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualMsiHash -ne $ManifestHash) {
        throw "SHA-256 verification failed for $MsiName! Got $ActualMsiHash expected $ManifestHash"
    }
    Write-Host "Verified MSI SHA-256: $ActualMsiHash"

    $Sig = Get-AuthenticodeSignature -FilePath $MsiPath
    if ($Sig.Status -ne "Valid") {
        if (-not $AllowUnsignedForDev) {
            throw "Authenticode signature verification failed ($($Sig.Status): $($Sig.StatusMessage)). Pass -AllowUnsignedForDev only for unsigned local lab builds."
        }
        Write-Warning "Authenticode signature is $($Sig.Status); continuing because -AllowUnsignedForDev was passed."
    } else {
        Write-Host "Verified Authenticode signature: $($Sig.SignerCertificate.Subject)"
    }

    if ($VerifyOnly) {
        Write-Host "Verification complete (-VerifyOnly); MSI not installed."
        return
    }

    if (-not $ServerUrl) {
        throw "-ServerUrl is required to install Kavach Agent silently."
    }

    $MsiArgs = @(
        "/i", "`"$MsiPath`"",
        "/qn",
        "SERVER_URL=`"$ServerUrl`""
    )
    if ($EnrollmentToken) {
        $MsiArgs += "ENROLLMENT_TOKEN=`"$EnrollmentToken`""
    }
    if ($ProxyUrl) {
        $MsiArgs += "PROXY_URL=`"$ProxyUrl`""
    }
    if ($CaBundlePath) {
        $MsiArgs += "CA_BUNDLE_PATH=`"$CaBundlePath`""
    }
    if ($EnableWUA) {
        $MsiArgs += "ENABLE_WUA=true"
    }

    Write-Host "Installing Kavach Agent $CleanVersion silently via msiexec..."
    $Proc = Start-Process -FilePath "msiexec.exe" -ArgumentList $MsiArgs -Wait -PassThru
    if ($Proc.ExitCode -ne 0) {
        throw "msiexec failed with exit code $($Proc.ExitCode)"
    }

    Write-Host "Kavach Agent $CleanVersion installed and verified."
}
finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TmpDir
    }
}
