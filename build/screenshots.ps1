<#
.SYNOPSIS
  Regenerates the website screenshots in docs/screenshots from made-up demo data (never your own).
  AuthTool briefly opens its windows on screen, draws them to PNG files and exits.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$shots = Join-Path $root 'docs/screenshots'
$demo = Join-Path ([IO.Path]::GetTempPath()) 'authtool-demo'

dotnet build (Join-Path $root 'src/AuthTool') -c Release --nologo -v quiet
if ($LASTEXITCODE) { throw 'Build failed.' }
$exe = Join-Path $root 'src/AuthTool/bin/Release/net10.0-windows/AuthTool.exe'

foreach ($theme in 'Dark', 'Light') {
    dotnet run --project (Join-Path $root 'tools/DemoData') -c Release -- $demo $theme | Out-Null
    if ($LASTEXITCODE) { throw 'Making demo data failed.' }
    $env:AUTHTOOL_DATA_DIR = $demo
    $env:AUTHTOOL_SCREENSHOTS = $shots
    try {
        $p = Start-Process $exe -ArgumentList '--background' -PassThru
        if (-not $p.WaitForExit(60000)) { $p.Kill(); throw "AuthTool didn't finish the $theme screenshots." }
    } finally {
        Remove-Item Env:AUTHTOOL_DATA_DIR, Env:AUTHTOOL_SCREENSHOTS
    }
}
Remove-Item $demo -Recurse -Force
Get-ChildItem $shots -Filter *.png | ForEach-Object { "{0}  {1:N0} KB" -f $_.Name, ($_.Length / 1KB) }
