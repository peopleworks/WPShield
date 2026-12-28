# Builds the two archives of a release and starts what is in them, from empty folders, the way a downloader does.
#
#   wpshield-<version>-win-x64-...zip           the gateway service and wpshield.exe, built by 'wpshield publish'
#   wpshield-desktop-<version>-win-x64-...zip   the desktop
#
# Each has its .sha256 beside it, which is what the quick start of the README compares.
#
# For the disposable runners of this repository only. It starts the packaged gateway with its shipped configuration, on
# 127.0.0.1:10000 with the evidence store on, and opens the desktop. On a host where WPShield is installed, the installed
# gateway would answer the probe in place of the packaged one, and the packaged one would reach for the same evidence store.
param([Parameter(Mandatory)][string]$Output)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'For a disposable GitHub runner only.' }

$version = ([xml](Get-Content Directory.Build.props -Raw)).SelectSingleNode('//Version').InnerText.Trim()
$suffix = "$version-win-x64-RESEARCH-PREVIEW-NOT-FOR-PRODUCTION"
$Output = (New-Item -ItemType Directory -Force $Output).FullName
$work = (New-Item -ItemType Directory -Force (Join-Path ([IO.Path]::GetTempPath()) "release-$([Guid]::NewGuid().ToString('N'))")).FullName

function Stop-Release([string]$Why) { Write-Host "::error::$Why"; exit 1 }

# An archive as somebody receives it: the checksum compared, then extracted where nothing else is.
function Expand-Checked([string]$Archive) {
    $expected = ((Get-Content "$Archive.sha256" -Raw).Trim() -split '\s+')[0]
    if ((Get-FileHash $Archive -Algorithm SHA256).Hash -ne $expected) { Stop-Release "$Archive does not match its .sha256." }
    $folder = Join-Path $work ([IO.Path]::GetFileNameWithoutExtension($Archive))
    Expand-Archive $Archive $folder
    # The operator's own configuration carries real host names. 'wpshield publish' refuses to package it; this looks again.
    if (Get-ChildItem $folder -Recurse -Filter 'appsettings.Local.json') { Stop-Release "$Archive carries appsettings.Local.json." }
    $folder
}

function Assert-Version([string]$Program) {
    if (-not (Test-Path $Program)) { Stop-Release "$Program is not in the archive." }
    $reported = (Get-Item $Program).VersionInfo.ProductVersion
    if (-not "$reported".StartsWith($version)) { Stop-Release "$Program reports $reported, not $version." }
    Write-Host "$([IO.Path]::GetFileName($Program)) $reported"
}

Write-Host '--- The service and the command line'
# 'wpshield publish' owns the packaging rules, and the package it makes is the one CI installs for real on every change.
dotnet run --project src/WPShield.Cli --configuration Release -- publish --output $Output
if ($LASTEXITCODE -ne 0) { Stop-Release 'wpshield publish failed.' }

Write-Host '--- The desktop'
$desktop = Join-Path $Output "wpshield-desktop-$suffix"
dotnet publish src/WPShield.Desktop/WPShield.Desktop.csproj --configuration Release --runtime win-x64 --self-contained true --output $desktop
if ($LASTEXITCODE -ne 0) { Stop-Release 'The desktop was not published.' }
Compress-Archive -Path (Join-Path $desktop '*') -DestinationPath "$desktop.zip"
$hash = (Get-FileHash "$desktop.zip" -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText("$desktop.zip.sha256", "$hash *wpshield-desktop-$suffix.zip`n")

Write-Host '--- What a downloader has'
$service = Expand-Checked (Join-Path $Output "wpshield-$suffix.zip")
$window = Expand-Checked "$desktop.zip"
Assert-Version (Join-Path $service 'WPShield.Gateway.exe')
Assert-Version (Join-Path $service 'wpshield.exe')
Assert-Version (Join-Path $window 'WPShield.Desktop.exe')

# The first program the quick start asks for.
$said = & (Join-Path $service 'wpshield.exe') --version | Out-String
if ($LASTEXITCODE -ne 0 -or -not $said.Contains($version)) { Stop-Release "wpshield.exe --version said '$said'." }

$stdout = Join-Path $work 'gateway.out'; $stderr = Join-Path $work 'gateway.err'
$gateway = Start-Process (Join-Path $service 'WPShield.Gateway.exe') -WorkingDirectory $service -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
try {
    # The shipped configuration binds 127.0.0.1:10000 and declares two placeholder sites.
    $ready = $false
    foreach ($attempt in 1..30) {
        Start-Sleep -Seconds 1
        if ($gateway.HasExited) { break }
        try {
            $response = Invoke-RestMethod -Uri 'http://127.0.0.1:10000/_wpshield/health/ready' -TimeoutSec 5
            if ($response.status -eq 'ready') { $ready = $true; break }
        } catch { }
    }
    if (-not $ready) {
        Get-Content $stdout, $stderr -ErrorAction SilentlyContinue
        Stop-Release 'The packaged gateway never reported ready on loopback.'
    }
    Write-Host "The gateway is ready, with $($response.sites) configured sites."
}
finally {
    if (-not $gateway.HasExited) { Stop-Process -Id $gateway.Id -Force }
}

# The site table is printed on every start so an operator can see what the gateway will actually route before any traffic
# reaches it. If that line ever stops appearing, this release should not ship.
if ((Get-Content $stdout -Raw) -notmatch 'wordpress-one') {
    Get-Content $stdout
    Stop-Release 'The gateway did not print its resolved site table at startup.'
}

# A window that opens and stays open. Without elevation or an evidence store it says so, which is not a failure.
$desktopProcess = Start-Process (Join-Path $window 'WPShield.Desktop.exe') -WorkingDirectory $window -PassThru
Start-Sleep -Seconds 15
if ($desktopProcess.HasExited) { Stop-Release "The packaged desktop closed by itself with code $($desktopProcess.ExitCode)." }
Stop-Process -Id $desktopProcess.Id -Force
Write-Host 'The desktop opened and stayed open.'

Get-ChildItem $Output -Filter '*.zip*' | ForEach-Object { Write-Host ('{0,12:N0}  {1}' -f $_.Length, $_.Name) }
