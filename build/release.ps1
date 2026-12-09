<#
.SYNOPSIS
  Builds a release of AuthTool: tests, a versioned single-file AuthTool.exe, an optional code signature,
  and AuthTool.exe.sha256. With -Publish it also creates the GitHub release that AuthTool's updater reads.

.EXAMPLE
  ./build/release.ps1 -Version 0.2.0                 # Build into artifacts/release/0.2.0 only.
  ./build/release.ps1 -Version 0.2.0 -Publish -Notes "Faster picker, 2FA backups"

.NOTES
  Code signing (optional; the build is unsigned when neither is set). Set one of these as User-scope
  environment variables:
    AUTHTOOL_SIGN_THUMBPRINT   Thumbprint of a code-signing certificate in your certificate store
                               (an OV certificate, often on a USB token).
    AUTHTOOL_SIGN_DLIB and AUTHTOOL_SIGN_METADATA
                               Azure Artifact Signing: the path to Azure.CodeSigning.Dlib.dll and to the
                               metadata.json naming your account and certificate profile.
  Once a release is signed, AuthTool only accepts updates signed by the same publisher.
#>
param(
    [Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
    [switch]$Publish,
    [string]$Notes = '',
    [string]$Repo = 'benjaminhk12/AuthTool',
    [string]$GitHubUser = 'benjaminhk12'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$out = Join-Path $root "artifacts/release/$Version"

Write-Host "Testing..." -ForegroundColor Cyan
dotnet test (Join-Path $root 'tests/AuthTool.Tests') -c Release --nologo -v quiet
if ($LASTEXITCODE) { throw 'Tests failed.' }

Write-Host "Building AuthTool $Version..." -ForegroundColor Cyan
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
dotnet publish (Join-Path $root 'src/AuthTool') -c Release -r win-x64 -p:PublishSingleFile=true `
    -p:Version=$Version -o $out --nologo -v quiet
if ($LASTEXITCODE) { throw 'Build failed.' }
Get-ChildItem $out -Exclude 'AuthTool.exe' | Remove-Item -Force
$exe = Join-Path $out 'AuthTool.exe'

function Get-UserVar([string]$name) { [Environment]::GetEnvironmentVariable($name, 'User') }
$thumb = Get-UserVar 'AUTHTOOL_SIGN_THUMBPRINT'
$dlib = Get-UserVar 'AUTHTOOL_SIGN_DLIB'
$meta = Get-UserVar 'AUTHTOOL_SIGN_METADATA'
if ($thumb -or ($dlib -and $meta)) {
    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.DirectoryName -like '*\x64' } | Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $signtool) { throw 'signtool.exe not found. Install the Windows SDK.' }
    Write-Host "Signing..." -ForegroundColor Cyan
    if ($thumb) {
        & $signtool.FullName sign /sha1 $thumb /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $exe
    } else {
        & $signtool.FullName sign /fd SHA256 /tr http://timestamp.acs.microsoft.com /td SHA256 /dlib $dlib /dmdf $meta $exe
    }
    if ($LASTEXITCODE) { throw 'Signing failed.' }
} else {
    Write-Host "Not signed (no AUTHTOOL_SIGN_* variables set)." -ForegroundColor Yellow
}

$hash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -Path "$exe.sha256" -Value "$hash  AuthTool.exe" -Encoding ascii -NoNewline
$size = [math]::Round((Get-Item $exe).Length / 1MB, 2)
Write-Host "Built $exe ($size MB), SHA-256 $hash" -ForegroundColor Green

if ($Publish) {
    # Use the personal GitHub account's token for this command only; the active gh account is unchanged.
    $env:GH_TOKEN = (gh auth token --user $GitHubUser)
    try {
        if (-not $Notes) { $Notes = "AuthTool $Version" }
        # The notes also go up as a file: AuthTool's updater reads it without using GitHub's rate-limited API.
        $notesFile = Join-Path $out 'AuthTool.notes.txt'
        Set-Content -Path $notesFile -Value $Notes -Encoding utf8
        gh release create "v$Version" $exe "$exe.sha256" $notesFile --repo $Repo --title "AuthTool $Version" --notes $Notes
        if ($LASTEXITCODE) { throw 'Creating the GitHub release failed.' }
        Write-Host "Published https://github.com/$Repo/releases/tag/v$Version" -ForegroundColor Green
    } finally { Remove-Item Env:GH_TOKEN }
}
