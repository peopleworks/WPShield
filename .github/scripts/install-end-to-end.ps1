# Installs WPShield as a real Windows service, four ways, and reads back what Windows kept.
#
# For the disposable runners of this repository only. It registers a service, installs IIS and changes permissions, so it
# refuses to run anywhere else. The unit tests cover the order of the steps; this covers what only Windows can answer:
# whether the account is accepted, whether the service starts, and whether the permissions we print are enough.
param([Parameter(Mandatory)][string]$Build)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'For a disposable GitHub runner only.' }

$wpshield = Join-Path $Build 'wpshield.exe'
$installed = 'C:\Program Files\WPShield'
$logs = 'C:\ProgramData\WPShield\logs'
$config = "$env:windir\System32\inetsrv\config"
$work = New-Item -ItemType Directory -Force (Join-Path $env:RUNNER_TEMP 'install-test')
$script:failed = 0

function Check([string]$What, [bool]$Ok, $Detail = '') {
    Write-Host ("{0}  {1}{2}" -f ($(if ($Ok) { 'ok  ' } else { 'FAIL' })), $What, $(if ($Ok) { '' } else { "`n      got: $Detail" }))
    if (-not $Ok) { $script:failed++ }
}
function Wait-Until([scriptblock]$Condition, [int]$Seconds = 90) {
    $until = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $until) { if (& $Condition) { return $true }; Start-Sleep -Seconds 2 }
    return [bool](& $Condition)
}
function Get-Health { try { (Invoke-WebRequest 'http://127.0.0.1:10000/_wpshield/health/ready' -UseBasicParsing -TimeoutSec 5).Content } catch { "$_" } }
function Get-LogSince([datetime]$Since) {
    (Get-ChildItem $logs -Filter *.jsonl -ErrorAction SilentlyContinue | Where-Object LastWriteTime -ge $Since | Get-Content) -join "`n"
}
function Assert-Service([string]$When) {
    $service = Get-CimInstance Win32_Service -Filter "Name='WPShield'"
    Check "$When`: runs as NT SERVICE\WPShield" ($service.StartName -eq 'NT SERVICE\WPShield') $service.StartName
    Check "$When`: starts with Windows" ($service.StartMode -eq 'Auto') $service.StartMode
    Check "$When`: cannot interact with the desktop" (-not $service.DesktopInteract) $service.DesktopInteract
    Check "$When`: its path has quotes" ($service.PathName -eq "`"$installed\WPShield.Gateway.exe`"") $service.PathName
    Check "$When`: answers, with no site routes" (Wait-Until { (Get-Health) -match '"sites":0' }) (Get-Health)
    Check "$When`: nothing landed beside the folder" (-not ($beside = Get-ChildItem 'C:\Program Files' | Where-Object { $_.Name -like 'WPShield?*' })) "$beside"
    $healthy = Wait-Until { & $wpshield status | Out-Null; $LASTEXITCODE -eq 0 } 60
    Check "$When`: status calls it healthy" $healthy ((& $wpshield status) -join "`n")
}

$first = Join-Path $work 'first.json'
$second = Join-Path $work 'second.json'
Set-Content $first '{ "Evidence": { "Enabled": true, "CollectorOnly": true } }'
Set-Content $second '{ "Evidence": { "Enabled": true, "CollectorOnly": true }, "Note": "second" }'

Write-Host '--- 1. Over a service somebody registered by hand: interactive, disabled, LocalSystem, a path with no quotes'
New-Service WPShield -BinaryPathName "$installed\WPShield.Gateway.exe" -StartupType Disabled | Out-Null
sc.exe config WPShield type= interact type= own | Out-Null
Check 'the starting point is an interactive service' ((Get-CimInstance Win32_Service -Filter "Name='WPShield'").DesktopInteract) ''
$before = (& $wpshield status) -join "`n"
Check 'status reads the whole path without quotes' ($before -match [regex]::Escape($installed) -and $before -match 'no quotes') $before
Push-Location $Build
& $wpshield install --path . --config $first --start
Check 'install --path . succeeds' ($LASTEXITCODE -eq 0) $LASTEXITCODE
Pop-Location
Assert-Service 'over an existing service'
$expected = (Get-ChildItem $Build -Recurse -File).Count + 1
Check 'every file of the build is in place' ((Get-ChildItem $installed -Recurse -File).Count -eq $expected) (Get-ChildItem $installed -Recurse -File).Count

Write-Host '--- 2. An upgrade, with a path that ends in a separator and another configuration'
& $wpshield install --path "$Build\" --config $second --start
Check 'install --path with a separator at the end succeeds' ($LASTEXITCODE -eq 0) $LASTEXITCODE
Assert-Service 'after an upgrade'
$kept = @(Get-ChildItem $installed -Filter 'appsettings.Local.json.*.bak')
Check 'the configuration that was there is kept' ($kept.Count -eq 1 -and (Get-Content $kept[0].FullName -Raw) -eq (Get-Content $first -Raw)) $kept.Count
& $wpshield install --path "$Build\" --config $second --start | Out-Null
Check 'the same configuration is not kept twice' (@(Get-ChildItem $installed -Filter 'appsettings.Local.json.*.bak').Count -eq 1) ''

Write-Host '--- 3. The IIS permissions'
# The runner's image has IIS with its logs off.
Install-WindowsFeature Web-Server, Web-Http-Logging -IncludeManagementTools | Out-Null
$appcmd = "$env:windir\System32\inetsrv\appcmd.exe"
& $appcmd list config /section:httpLogging
& $appcmd set config /section:httpLogging /dontLog:false /commit:apphost | Out-Null
& $appcmd set site 'Default Web Site' /logFile.enabled:true /logFile.logFormat:W3C | Out-Null
Start-Service W3SVC
& $appcmd start site 'Default Web Site' | Out-Null
& $appcmd list site 'Default Web Site' /config
1..3 | ForEach-Object { try { Write-Host "request: $((Invoke-WebRequest 'http://localhost/' -UseBasicParsing -TimeoutSec 20).StatusCode)" } catch { Write-Host "request: $_" } }
netsh http flush logbuffer | Out-Null
$folder = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles\W3SVC1'
Check 'the site has a log folder' (Wait-Until { Test-Path $folder } 60) "$(Get-ChildItem (Split-Path $folder) -ErrorAction SilentlyContinue) $(Get-Service W3SVC, HTTP | Out-String)"
$sid = ([System.Security.Principal.NTAccount]'NT SERVICE\WPShield').Translate([System.Security.Principal.SecurityIdentifier]).Value

# The two files without the folder: what the guide said before. IIS does not answer, and the collector must not wait for it.
icacls "$config\applicationHost.config" /grant "*${sid}:(R)" /q | Out-Null
icacls "$config\redirection.config" /grant "*${sid}:(R)" /q | Out-Null
$since = Get-Date; Restart-Service WPShield
Check 'without the folder, the service says which permission is missing' `
    (Wait-Until { (Get-LogSince $since) -match 'IIS configuration folder as well as its files' }) (Get-LogSince $since)
Check 'without the folder, it still collects the rest' (Wait-Until { (Get-LogSince $since) -match 'Web evidence started' }) ''

# Exactly the lines the installer prints, in both PowerShells.
$lines = (& $wpshield install --path $Build --dry-run) | ForEach-Object { $_.Trim() }
$from = [array]::FindIndex([string[]]$lines, [Predicate[string]] { param($l) $l.StartsWith('$wpSid = ') })
$to = [array]::FindIndex([string[]]$lines, [Predicate[string]] { param($l) $l.StartsWith('$wpFolders | ') })
Check 'the installer prints the permissions block' ($from -ge 0 -and $to -gt $from) "$from..$to"
$block = Join-Path $work 'grants.ps1'
Set-Content $block $lines[$from..$to]
foreach ($shell in 'powershell.exe', 'pwsh.exe') {
    foreach ($path in $config, "$config\applicationHost.config", "$config\redirection.config", $folder) { icacls $path /remove "*$sid" /q | Out-Null }
    & $shell -NoProfile -ExecutionPolicy Bypass -File $block
    foreach ($path in $config, "$config\applicationHost.config", "$config\redirection.config", $folder) {
        $granted = (Get-Acl $path).GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq $sid }
        Check "$shell`: grants read on $path" ([bool]$granted -and -not ($granted.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::WriteData)) $granted.FileSystemRights
    }
}
$since = Get-Date; Restart-Service WPShield
Check 'with the block, the IIS logs are read' (Wait-Until { (Get-LogSince $since) -match 'Web evidence started.*Sensor=collected' }) (Get-LogSince $since)
Check 'with the block, the site is read' ((& $wpshield web) -join "`n" -match 'Default Web Site') ((& $wpshield web) -join "`n")

Write-Host '--- 4. Removed, and installed as new'
& $wpshield uninstall --remove-files
Check 'uninstall succeeds' ($LASTEXITCODE -eq 0) $LASTEXITCODE
Check 'the service is gone' (Wait-Until { -not (Get-Service WPShield -ErrorAction SilentlyContinue) } 60) ''
& $wpshield install --path $Build --config $first --start
Check 'a new install succeeds' ($LASTEXITCODE -eq 0) $LASTEXITCODE
Assert-Service 'as new'

if ($script:failed) { Write-Host "$script:failed check(s) failed."; exit 1 }
Write-Host 'Every check passed.'
exit 0
