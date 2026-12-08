[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("amd64", "arm64", "arm", "mips64", "mips")]
    [string]$Architecture,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$OpenWrtSdk
)

$ErrorActionPreference = "Stop"
$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$packageDir = Join-Path $PSScriptRoot "package\aegis-v4"

$archGoMap = @{
    amd64 = "amd64"
    arm64 = "arm64"
    arm = "arm"
    mips64 = "mips64"
    mips = "mips"
}

$goArch = $archGoMap[$Architecture]
Push-Location (Join-Path $repoRoot "core")
try {
    $env:GOOS = "linux"
    $env:GOARCH = $goArch
    $env:CGO_ENABLED = "0"
    go build -trimpath -ldflags="-s -w" -o (Join-Path $packageDir "aegis-v4") ./cmd/aegis-v4
    if ($LASTEXITCODE -ne 0) { throw "aegis-v4 cross-build failed" }
    go build -trimpath -ldflags="-s -w" -o (Join-Path $packageDir "aegis-v4-linux-home") ./cmd/aegis-v4-linux-home
    if ($LASTEXITCODE -ne 0) { throw "aegis-v4-linux-home cross-build failed" }
}
finally {
    Pop-Location
    Remove-Item Env:\GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:\GOARCH -ErrorAction SilentlyContinue
    Remove-Item Env:\CGO_ENABLED -ErrorAction SilentlyContinue
}

if (-not (Test-Path $OpenWrtSdk)) {
    throw "OpenWrt SDK directory does not exist: $OpenWrtSdk"
}

$sdkPackageDir = Join-Path $OpenWrtSdk "package\aegis-v4"
New-Item -ItemType Directory -Force -Path $sdkPackageDir | Out-Null
Copy-Item (Join-Path $packageDir "Makefile") $sdkPackageDir -Force
Copy-Item (Join-Path $packageDir "aegis-v4") $sdkPackageDir -Force
Copy-Item (Join-Path $packageDir "aegis-v4-linux-home") $sdkPackageDir -Force
Copy-Item (Join-Path $PSScriptRoot "aegis-v4.init") $sdkPackageDir -Force
Copy-Item (Join-Path $PSScriptRoot "aegis-v4.config") $sdkPackageDir -Force
Copy-Item (Join-Path $PSScriptRoot "aegis-v4-fw4") $sdkPackageDir -Force
Copy-Item (Join-Path $PSScriptRoot "aegis-v4-hotplug") $sdkPackageDir -Force

Write-Output "Staged OpenWrt aegis-v4 package in $sdkPackageDir"
