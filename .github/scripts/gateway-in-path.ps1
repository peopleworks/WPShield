# Puts the gateway in front of a site on a real IIS, the way an operator does it, and tries to get past it.
#
# For the disposable runners of this repository only: it installs IIS, URL Rewrite and ARR, turns on two server-wide proxy
# settings and edits the hosts file, so it refuses to run anywhere else. The unit tests cover the order of the steps and the
# refusals; this covers what only IIS can answer: what the rewrite rule does with a request a visitor made up.
param([Parameter(Mandatory)][string]$Build)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'For a disposable GitHub runner only.' }

$wpshield = Join-Path $Build 'wpshield.exe'
$appcmd = "$env:windir\System32\inetsrv\appcmd.exe"
$work = (New-Item -ItemType Directory -Force (Join-Path $env:RUNNER_TEMP 'path-test')).FullName
$root = (New-Item -ItemType Directory -Force 'C:\lab\site').FullName
$otherRoot = (New-Item -ItemType Directory -Force 'C:\lab\other').FullName
$script:failed = 0

function Check([string]$What, [bool]$Ok, $Detail = '') {
    Write-Host ("{0}  {1}{2}" -f ($(if ($Ok) { 'ok  ' } else { 'FAIL' })), $What, $(if ($Ok) { '' } else { "`n      got: $Detail" }))
    if (-not $Ok) { $script:failed++ }
}
# One request, as a visitor makes it: status, whether WPShield answered, where it redirects and what the page saw.
function Ask([string]$Url, [string[]]$More = @()) {
    $ErrorActionPreference = 'Continue'
    $head = Join-Path $work 'head.txt'; $body = Join-Path $work 'body.txt'
    Remove-Item $head, $body -ErrorAction SilentlyContinue
    $status = & curl.exe -skg --path-as-is --max-time 40 -D $head -o $body -w '%{http_code}' @More $Url
    $headers = @(Get-Content $head -ErrorAction SilentlyContinue); $lines = @(Get-Content $body -ErrorAction SilentlyContinue)
    $saw = @{}; foreach ($line in $lines) { if ($line -match '^(\w+)=(.*)$') { $saw[$Matches[1]] = $Matches[2] } }
    [pscustomobject]@{
        Status = $status; Stamped = [bool]($headers -match '^X-WPShield-Request-ID:'); Saw = $saw; Body = ($lines -join ' ')
        Location = (($headers -match '^Location:') -join '') -replace '^Location:\s*', ''
    }
}
function Show($Answer) { "status $($Answer.Status), through WPShield $($Answer.Stamped), location '$($Answer.Location)', body $($Answer.Body.Substring(0, [Math]::Min(400, $Answer.Body.Length)))" }
function Run-Shield { $ErrorActionPreference = 'Continue'; $script:said = (& $wpshield @args 2>&1 | Out-String -Width 4096); $script:code = $LASTEXITCODE; Write-Host $script:said }

Write-Host '--- IIS with URL Rewrite and ARR'
Install-WindowsFeature Web-Server, Web-Asp-Net45, Web-Http-Logging, Web-IP-Security -IncludeManagementTools | Out-Null
$modules = @(
    @{ Name = 'rewrite.msi'; Url = 'https://download.microsoft.com/download/1/2/8/128E2E22-C1B9-44A4-BE2A-5859ED1D4592/rewrite_amd64_en-US.msi'; Hash = '37342FF2F585F263F34F48E9DE59EB1051D61015A8E967DBDE4075716230A32A' }
    @{ Name = 'arr.msi'; Url = 'https://download.microsoft.com/download/E/9/8/E9849D6A-020E-47E4-9FD0-A023E99B54EB/requestRouter_amd64.msi'; Hash = 'FB61FDB7101795A34D5129CB37EEE43AB675C7ED76BA3A3B23B039D8C90C2A4B' }
)
foreach ($module in $modules) {
    $file = Join-Path $work $module.Name
    & curl.exe -sSfL --retry 4 -o $file $module.Url
    $hash = (Get-FileHash $file).Hash; $signer = Get-AuthenticodeSignature $file
    Write-Host "$($module.Name) $hash $($signer.Status) $($signer.SignerCertificate.Subject)"
    if ($hash -ne $module.Hash) { throw "$($module.Name) is not the file this test was written with." }
    if ($signer.Status -ne 'Valid' -or $signer.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw "$($module.Name) is not signed by Microsoft." }
    $install = Start-Process msiexec.exe -ArgumentList "/i `"$file`" /qn /norestart" -Wait -PassThru
    if ($install.ExitCode -notin 0, 3010) { throw "$($module.Name) did not install: $($install.ExitCode)" }
}

Write-Host '--- A site that behaves like WordPress over https, and a neighbour'
# The runner's own address, as routing sees it: connecting a UDP socket sends nothing. Get-NetIPConfiguration fails on some.
$route = New-Object Net.Sockets.UdpClient; $route.Connect('192.0.2.1', 9)
$address = $route.Client.LocalEndPoint.Address.ToString(); $route.Close()
Add-Content "$env:windir\System32\drivers\etc\hosts" "`r`n$address lab.example`r`n$address www.lab.example`r`n$address neighbour.example`r`n$address secure.example"
Set-Content "$root\wp-config.php" "<?php if ( isset( `$_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) { `$_SERVER['HTTPS'] = 'on'; }"
Set-Content "$root\plain.txt" 'file=plain'
Set-Content "$otherRoot\index.html" 'neighbour=here'
# The page sends http visitors to https, as WordPress does, and says what reached it. With forget.txt it is a site whose
# wp-config.php does not translate the scheme.
Set-Content "$root\index.aspx" @'
<%@ Page Language="C#" ValidateRequest="false" %><%
var forwarded = Request.Headers["X-Forwarded-Proto"];
var secure = Request.ServerVariables["HTTPS"] == "on" || (forwarded == "https" && !System.IO.File.Exists(Server.MapPath("~/forget.txt")));
if (!secure) { Response.StatusCode = 301; Response.AddHeader("Location", "https://" + Request.Headers["Host"] + Request.RawUrl); Response.End(); }
if (Request.QueryString["go"] != null) { Response.StatusCode = 302; Response.AddHeader("Location", Request.QueryString["go"]); Response.End(); }
Response.ContentType = "text/plain";
Response.Write("url=" + Request.RawUrl + "\noriginal=" + Request.Headers["X-Original-URL"] + "\nunencoded=" + Request.ServerVariables["UNENCODED_URL"] + "\nlocal=" + Request.ServerVariables["LOCAL_ADDR"] + "\nport=" + Request.ServerVariables["SERVER_PORT"]
  + "\nremote=" + Request.ServerVariables["REMOTE_ADDR"] + "\nproto=" + forwarded + "\nclient=" + Request.Headers["X-Forwarded-For"]
  + "\nhost=" + Request.Headers["Host"] + "\nbytes=" + Request.TotalBytes + "\n");
%>
'@
$webConfig = @'
<configuration>
  <system.web><compilation targetFramework="4.8" /><httpRuntime targetFramework="4.8" requestPathInvalidCharacters="" requestValidationMode="2.0" maxRequestLength="65536" /></system.web>
  <system.webServer>
    <httpErrors existingResponse="PassThrough" />
    <security><requestFiltering allowDoubleEscaping="true" /></security>
    <rewrite><rules>
      <rule name="WordPress: http://lab.example" patternSyntax="Wildcard">
        <match url="*" />
        <conditions>
          <add input="{REQUEST_FILENAME}" matchType="IsFile" negate="true" />
          <add input="{REQUEST_FILENAME}" matchType="IsDirectory" negate="true" />
        </conditions>
        <action type="Rewrite" url="index.aspx" />
      </rule>
    </rules></rewrite>
  </system.webServer>
</configuration>
'@
Set-Content "$root\web.config" $webConfig
& $appcmd set config /section:defaultDocument "/+files.[value='index.aspx']" /commit:apphost | Out-Null
& $appcmd stop site 'Default Web Site' | Out-Null
$certificate = New-SelfSignedCertificate -DnsName lab.example, www.lab.example, neighbour.example, secure.example -CertStoreLocation Cert:\LocalMachine\My
# And one that answers over https only, with a folder of its own.
$secureRoot = 'C:\lab\secure'; Copy-Item $root $secureRoot -Recurse
foreach ($site in @{ Name = 'secure'; Root = $secureRoot; Hosts = , 'secure.example' }, @{ Name = 'lab'; Root = $root; Hosts = 'lab.example', 'www.lab.example' }, @{ Name = 'neighbour'; Root = $otherRoot; Hosts = , 'neighbour.example' }) {
    $bindings = ($site.Hosts | ForEach-Object { if ($site.Name -ne 'secure') { "http/*:80:$_" }; "https/*:443:$_" }) -join ','
    & $appcmd add site "/name:$($site.Name)" "/bindings:$bindings" "/physicalPath:$($site.Root)" | Out-Host
    foreach ($name in $site.Hosts) {
        & $appcmd set site "$($site.Name)" "/bindings.[protocol='https',bindingInformation='*:443:$name'].sslFlags:1" | Out-Null
        & netsh http add sslcert "hostnameport=${name}:443" "certhash=$($certificate.Thumbprint)" 'appid={4dc3e181-e14b-4a21-b022-59fc669b0914}' certstorename=MY | Out-Null
    }
}
Start-Service W3SVC; & $appcmd start site lab | Out-Null; & $appcmd start site neighbour | Out-Null; & $appcmd start site secure | Out-Null
$direct = $null; foreach ($try in 1..30) { $direct = Ask 'https://lab.example/'; if ($direct.Status -eq '200') { break }; Start-Sleep 2 }
Check 'the site answers by itself' ($direct.Status -eq '200' -and -not $direct.Stamped) (Show $direct)
Check 'a name of the visitor does not change the address the connection arrived on' ($direct.Saw.local -eq $address -and $direct.Saw.port -eq '443') (Show $direct)
foreach ($forged in 'lab.example:8081', 'lab.example:443', 'lab.example') {
    $answer = Ask 'https://lab.example/' @('-H', "Host: $forged")
    Write-Host "fact: Host '$forged' over 443 gives $(Show $answer)"
}
$plainHttp = Ask 'http://lab.example/'
Check 'and sends http to https' ($plainHttp.Status -eq '301' -and $plainHttp.Location -eq 'https://lab.example/') (Show $plainHttp)

# Whether the list of allowed variables may live in web.config, which is where it was written at first.
Set-Content "$root\web.config" ($webConfig -replace '<rewrite>', '<rewrite><allowedServerVariables><add name="HTTP_X_FORWARDED_PROTO" /></allowedServerVariables>')
Start-Sleep 3; Write-Host "fact: allowedServerVariables in web.config gives $(Show (Ask 'https://lab.example/'))"
Set-Content "$root\web.config" $webConfig; Start-Sleep 3

$paths = '/plain.txt', '/a%20b/c', '/caf%C3%A9/', '/a+b/?x=1&y=%2Fz%20w', '/wp-json/x?filter[a]=1', '/100%25/', '/a%2Fb', '/a//b', '/x/%252e%252e%252fy', '/%C3%B1?q=%C3%B1'
$expected = @{}; foreach ($path in $paths) { $expected[$path] = (Ask "https://lab.example$path").Body }

Write-Host '--- The service as it runs on a server that only collects'
$config = Join-Path $work 'collector.json'
Set-Content $config '{ "Evidence": { "Enabled": true, "CollectorOnly": true } }'
Run-Shield install --path $Build --config $config --start
Check 'the install succeeds' ($script:code -eq 0) $script:code
Add-LocalGroupMember -SID S-1-5-32-573 -Member 'NT SERVICE\WPShield'

$appHost = "$env:windir\System32\inetsrv\config\applicationHost.config"
$unchanged = (Get-FileHash $appHost).Hash + (Get-FileHash "$root\web.config").Hash
Run-Shield setup --site lab --destination-port 8081
Check 'setup stops while ARR is not a proxy, and changes nothing in IIS' `
    ($script:code -eq 1 -and $unchanged -eq (Get-FileHash $appHost).Hash + (Get-FileHash "$root\web.config").Hash) $script:code
& $appcmd set config -section:system.webServer/proxy /enabled:true /preserveHostHeader:true /commit:apphost | Out-Host
foreach ($site in 'lab', 'secure') {
    Run-Shield setup --site $site --destination-port 8081
    Check "nor while ARR would rewrite the redirects of $site" ($script:code -eq 1 -and $script:said -match 'PRE-022') $script:code
}
& $appcmd set config -section:system.webServer/proxy /reverseRewriteHostInResponseHeaders:false /commit:apphost | Out-Host

Write-Host '--- A site over https only'
function Assert-Secure([string]$When) {
    $page = Ask 'https://secure.example/'
    Check "$When`: the https-only site answers through WPShield, on its own private port" ($page.Status -eq '200' -and $page.Stamped -and $page.Saw.port -eq '8082' -and $page.Saw.client -eq $address) (Show $page)
    $forged = Ask 'https://secure.example/' @('-H', 'X-WPShield-Request-ID: x')
    Check "$When`: and a forged identifier does not get past it" ($forged.Status -eq '508') (Show $forged)
    foreach ($to in 'https://secure.example/x?a=b', 'https://www.secure.example/x', '/x') {
        $answer = Ask "https://secure.example/?go=$([uri]::EscapeDataString($to))"
        Check "$When`: its redirect to $to still goes there" ($answer.Location -eq $to) (Show $answer)
    }
}
Run-Shield setup --site secure --destination-port 8082
Check 'setup completes' ($script:code -eq 0) $script:code
Assert-Secure 'alone'
# Why the setting is refused, measured: with it on, every redirect that names another address is lost.
& $appcmd set config -section:system.webServer/proxy /reverseRewriteHostInResponseHeaders:true /commit:apphost | Out-Null; Start-Sleep 3
$lost = Ask "https://secure.example/?go=$([uri]::EscapeDataString('https://neighbour.example/x'))"
Check 'with the ARR setting on, a redirect to another site never leaves' ($lost.Location -eq 'https://secure.example/x') (Show $lost)
& $appcmd set config -section:system.webServer/proxy /reverseRewriteHostInResponseHeaders:false /commit:apphost | Out-Null; Start-Sleep 3

Write-Host '--- A site that forgets the scheme is found before any visitor is'
Set-Content "$root\forget.txt" ''
Run-Shield setup --site lab --destination-port 8081
Check 'the rehearsal refuses it' ($script:code -eq 1 -and $script:said -match 'the rehearsal failed' -and $script:said -match 'ERR_TOO_MANY_REDIRECTS') $script:code
$answer = Ask 'https://lab.example/'
Check 'and the site never stopped answering by itself' ($answer.Status -eq '200' -and -not $answer.Stamped) (Show $answer)
Check 'and the private binding is gone again' (-not ((& $appcmd list site lab) -match '8081')) (& $appcmd list site lab)
Remove-Item "$root\forget.txt"

Write-Host '--- In the path'
Run-Shield setup --site lab --destination-port 8081
Check 'setup completes' ($script:code -eq 0) $script:code
function Assert-Path([string]$When) {
    $home1 = Ask 'https://lab.example/'
    Check "$When`: the site answers through WPShield" ($home1.Status -eq '200' -and $home1.Stamped) (Show $home1)
    Check "$When`: the page is served from the private address" ($home1.Saw.local -eq '127.0.0.1' -and $home1.Saw.port -eq '8081') (Show $home1)
    Check "$When`: WordPress is told https and the real visitor" ($home1.Saw.proto -eq 'https' -and $home1.Saw.client -eq $address) (Show $home1)
    $www = Ask 'https://www.lab.example/'
    Check "$When`: the www name answers through WPShield" ($www.Status -eq '200' -and $www.Stamped) (Show $www)
    foreach ($value in 'x', '00000000000000000000000000000000') {
        $forged = Ask 'https://lab.example/' @('-H', "X-WPShield-Request-ID: $value")
        Check "$When`: a forged identifier does not get past it" ($forged.Status -eq '508' -and $forged.Stamped) (Show $forged)
    }
    $empty = Ask 'https://lab.example/' @('-H', 'X-WPShield-Request-ID;')
    Check "$When`: nor an empty one" $empty.Stamped (Show $empty)
    foreach ($name in 'lab.example:8081', 'lab.example:443', 'LAB.example') {
        $forged = Ask 'https://lab.example/' @('-H', "Host: $name")
        Check "$When`: nor the name '$name'" ($forged.Stamped -or $forged.Status -notmatch '^2') (Show $forged)
    }
    $forged = Ask 'https://lab.example/' @('-H', 'X-Forwarded-For: 127.0.0.1', '-H', 'X-Forwarded-Proto: http', '-H', 'X-Original-URL: /other', '-H', 'X-Forwarded-Host: 127.0.0.1:8081')
    Check "$When`: nor forged forwarding headers, which do not reach the site" ($forged.Stamped -and $forged.Saw.client -eq $address -and $forged.Saw.proto -eq 'https' -and $forged.Saw.url -eq '/' -and $forged.Saw.original -ne '/other') (Show $forged)
    $neighbour = Ask 'https://neighbour.example/'
    Check "$When`: the neighbour is not touched" ($neighbour.Status -eq '200' -and -not $neighbour.Stamped) (Show $neighbour)
}
Assert-Path 'set up'
Assert-Secure 'with a second site'
$plainHttp = Ask 'http://lab.example/'
Check 'http is still sent to https, through WPShield' ($plainHttp.Status -eq '301' -and $plainHttp.Stamped -and $plainHttp.Location -eq 'https://lab.example/') (Show $plainHttp)
# ARR rewrites redirects to the name it proxied for, so each shape has to come out as the site wrote it.
foreach ($to in 'https://lab.example/x?a=b', 'https://lab.example:443/x', 'https://www.lab.example/x', 'http://lab.example/x', '/x', 'https://neighbour.example/x') {
    $answer = Ask "https://lab.example/?go=$([uri]::EscapeDataString($to))"
    Check "a redirect to $to still goes there" ($answer.Location -eq $to) (Show $answer)
}
$plainHttp = Ask 'http://lab.example/some/page?a=b'
Check 'and a page keeps its path when http is sent to https' ($plainHttp.Location -eq 'https://lab.example/some/page?a=b') (Show $plainHttp)
$settled = Ask 'http://www.lab.example/some/page' @('-L', '--max-redirs', '5')
Check 'and a browser arrives' ($settled.Body -match 'proto=https' -and $settled.Body -match 'host=www.lab.example') (Show $settled)
foreach ($path in $paths) {
    $answer = Ask "https://lab.example$path"
    $same = ($answer.Body -replace '(unencoded|local|port|remote|proto|client)=\S*', '') -eq ($expected[$path] -replace '(unencoded|local|port|remote|proto|client)=\S*', '')
    Check "the page sees the same address for $path" ($same -and $answer.Stamped) "$(Show $answer)`n      direct: $($expected[$path])"
}
$upload = Join-Path $work 'upload.bin'; [IO.File]::WriteAllBytes($upload, (New-Object byte[] 3000000))
$posted = Ask 'https://lab.example/post' @('-F', "file=@$upload;filename=photo.bin")
Check 'a 3 MB upload arrives' ($posted.Status -eq '200' -and [int]$posted.Saw.bytes -gt 3000000) (Show $posted)
$allowed = (& $appcmd list config neighbour -section:system.webServer/rewrite/allowedServerVariables) -join ' '
Check 'the variable is allowed for this site only' ($allowed -notmatch 'FORWARDED_PROTO') $allowed

Write-Host '--- An IP restriction on a folder, and a limit per address'
# IIS does not tell one 127.x.x.x from another, so the second visitor has an address that is not loopback.
$second = '198.51.100.7'
& netsh interface ipv4 add address 'Loopback Pseudo-Interface 1' $second 255.255.255.255 store=active | Out-Host
foreach ($try in 1..20) { if (Get-NetIPAddress -IPAddress $second -AddressState Preferred -ErrorAction SilentlyContinue) { break }; Start-Sleep 1 }
New-Item -ItemType Directory -Force "$root\wp-admin" | Out-Null; Set-Content "$root\wp-admin\index.aspx" ((Get-Content "$root\index.aspx" -Raw) -replace '"url="', '"panel=open\nurl="')
$asSecond = '--resolve', "lab.example:443:$second"
$panel = 'https://lab.example/wp-admin/'
# IIS adds the slash to a folder with a redirect written with the scheme of the connection it was asked on, which behind
# WPShield is the private http one. The gateway gives it the visitor's https back, and nothing else.
$folder = Ask 'https://lab.example/wp-admin'
Check 'a folder asked for without its slash stays on https' ($folder.Status -eq '301' -and $folder.Stamped -and $folder.Location -eq 'https://lab.example/wp-admin/') (Show $folder)
$folder = Ask 'http://lab.example/wp-admin'
Check 'and over http it is left as IIS wrote it' ($folder.Status -eq '301' -and $folder.Stamped -and $folder.Location -eq 'http://lab.example/wp-admin/') (Show $folder)
Write-Host "fact: with a query the folder gives $(Show (Ask 'https://lab.example/wp-admin?a=b'))"
function Restrict([string]$Unlisted, [string[]]$Listed, [string]$As) {
    & $appcmd clear config 'lab/wp-admin' -section:system.webServer/security/ipSecurity /commit:apphost | Out-Null
    $more = @($Listed | ForEach-Object { "/+[ipAddress='$_',allowed='$As']" })
    & $appcmd set config 'lab/wp-admin' -section:system.webServer/security/ipSecurity "/allowUnlisted:$Unlisted" @more /commit:apphost | Out-Null
    Start-Sleep 3
}
$spellings = '/wp-admin/', '/wp-admin', '/WP-ADMIN/index.aspx', '//wp-admin/index.aspx', '/./wp-admin/index.aspx', '/x/../wp-admin/index.aspx', '/%77p-admin/index.aspx', '/wp-admin%2Findex.aspx',
    '/x%2F..%2Fwp-admin/index.aspx', '/%2Fwp-admin/index.aspx', '/%2E/wp-admin/index.aspx', '/x/%2e%2e/wp-admin/index.aspx', '/x/%252e%252e/wp-admin/index.aspx', '/x%252F..%252Fwp-admin/index.aspx', '/%2577p-admin/index.aspx',
    '/wp-admin%252Findex.aspx', '/wp-admin./index.aspx', '/wp-admin%2e/index.aspx', '/wp-admin%20/index.aspx', '/wp-admin%2520/index.aspx', '/wp-admin\index.aspx', '/wp-admin%5Cindex.aspx', '/%5Cwp-admin/index.aspx', '/wp-admin%255Cindex.aspx',
    '/wp-admin::$INDEX_ALLOCATION/index.aspx', '/wp-admin;x/index.aspx', '/(S(x))/wp-admin/index.aspx', '/wp-admin/index.aspx/x', '/wp-admin/index.aspx%00', '/WP-ADM~1/index.aspx', '/index.aspx/../wp-admin/index.aspx', '/x/..%2Fwp-admin/index.aspx', '/x/..%5Cwp-admin/index.aspx', '/?/../wp-admin/index.aspx', '/%3F/../wp-admin/index.aspx', '/wp-admin%3Fx/index.aspx'
function Assert-Closed([string]$When) {
    foreach ($path in $spellings) {
        $answer = Ask "https://lab.example$path"
        Check "$When`: a stranger does not open the folder as $path" (-not $answer.Saw.panel) (Show $answer)
    }
    foreach ($forged in $second, '127.0.0.1') {
        $answer = Ask $panel @('-H', "X-Forwarded-For: $forged")
        Check "$When`: nor by saying they are $forged" ($answer.Status -eq '403') (Show $answer)
    }
    $answer = Ask $panel $asSecond
    Check "$When`: and the allowed visitor enters, through WPShield" ($answer.Status -eq '200' -and $answer.Stamped -and $answer.Saw.panel -eq 'open' -and $answer.Saw.client -eq $second) (Show $answer)
}
$answer = Ask $panel; $other = Ask $panel $asSecond
Check 'with no restriction both visitors enter' ($answer.Saw.panel -eq 'open' -and $other.Saw.panel -eq 'open' -and $other.Saw.client -eq $second) "$(Show $answer) / $(Show $other)"
Check 'and the site sees 127.0.0.1 as the address of both' ($answer.Saw.remote -eq '127.0.0.1' -and $other.Saw.remote -eq '127.0.0.1') "$(Show $answer) / $(Show $other)"
Restrict 'true' $address 'false'
Assert-Closed 'one address denied'

# Why the two are refused, measured: behind WPShield the allowed visitor is locked out too, and visitors share one limit.
Restrict 'false' $second 'true'
$answer = Ask $panel $asSecond
Check 'a folder open to one address is closed to that one too' ($answer.Status -eq '403') (Show $answer)
function Limit([string]$On) {
    & $appcmd set config lab -section:system.webServer/security/dynamicIpSecurity "/denyByRequestRate.enabled:$On" /denyByRequestRate.maxRequests:6 /denyByRequestRate.requestIntervalInMilliseconds:20000 /commit:apphost | Out-Null
    Start-Sleep 3
}
function Ask-Both { $null = foreach ($n in 1..5) { Ask 'https://lab.example/plain.txt' }; @(foreach ($n in 1..5) { (Ask 'https://lab.example/plain.txt' $asSecond).Status }) }
Limit 'true'; $shared = Ask-Both
Check 'and a limit of six is used up by another visitor' ($shared -contains '403') ($shared -join ',')
Run-Shield disable --site lab
Start-Sleep 22; $own = Ask-Both
Check 'while without WPShield each visitor has their own' (($own -join ',') -eq '200,200,200,200,200') ($own -join ',')
Limit 'false'
$answer = Ask $panel $asSecond; $stranger = Ask $panel
Check 'and the allowed visitor enters again, alone' ($answer.Saw.panel -eq 'open' -and $stranger.Status -eq '403') "$(Show $answer) / $(Show $stranger)"

$unchanged = (Get-FileHash $appHost).Hash + (Get-FileHash "$root\web.config").Hash
Run-Shield preflight --site lab
Check 'preflight blocks the site for it' ($script:code -eq 1 -and $script:said -match 'PRE-023' -and $script:said -notmatch 'PRE-024') $script:code
Run-Shield enable --site lab
Check 'enable refuses, and changes nothing' ($script:code -ne 0 -and $script:said -match 'lab/wp-admin' -and $unchanged -eq (Get-FileHash $appHost).Hash + (Get-FileHash "$root\web.config").Hash) $script:code
$line = [regex]::Match($script:said, '(?m)^\s*(& "\$env:windir\\System32\\inetsrv\\appcmd\.exe" set config .+?)\s*$').Groups[1].Value
Check 'it prints the line to paste' ($line -ne '') $script:said
& ([scriptblock]::Create($line)) | Out-Host; Start-Sleep 3
Limit 'true'
Run-Shield enable --site lab
Check 'enable refuses the limit as well' ($script:code -ne 0 -and $script:said -match 'how much one address may ask for') $script:code
Limit 'false'
# A server farm's rule belongs to the whole server, and the two ARR settings reach what it proxies.
& $appcmd set config -section:system.webServer/rewrite/globalRules "/+[name='farm']" "/[name='farm'].match.url:^never-asked$" "/[name='farm'].action.type:Rewrite" "/[name='farm'].action.url:http://192.0.2.10/" /commit:apphost | Out-Host
Run-Shield preflight --site lab
Check 'with the line pasted preflight has nothing against the folder' ($script:said -notmatch 'PRE-023|PRE-024') $script:code
Check 'and it names the server-wide rule that also uses ARR' ($script:said -match 'every site/farm') ((& $appcmd list config -section:system.webServer/rewrite/globalRules) -join ' ')
Check 'and the rule of WordPress that takes every request' ($script:said -match 'PRE-018') ''
& $appcmd clear config -section:system.webServer/rewrite/globalRules /commit:apphost | Out-Null
Run-Shield enable --site lab
Check 'and enable puts it in the path' ($script:code -eq 0) $script:code
Assert-Closed 'one address allowed, and 127.0.0.1'
& $appcmd clear config 'lab/wp-admin' -section:system.webServer/security/ipSecurity /commit:apphost | Out-Null; Start-Sleep 3

Write-Host '--- Out, and in again'
Run-Shield disable --site lab
Start-Sleep 3; $answer = Ask 'https://lab.example/'
Assert-Secure 'the other site disabled'
Check 'disable gives the site back' ($script:code -eq 0 -and $answer.Status -eq '200' -and -not $answer.Stamped) (Show $answer)
Run-Shield enable --site lab
Check 'enable puts it back in the path' ($script:code -eq 0) $script:code
Assert-Path 'enabled again'

Write-Host '--- An upgrade over a site that is behind it'
Run-Shield install --path $Build --start
Check 'the upgrade succeeds' ($script:code -eq 0) $script:code
foreach ($try in 1..30) { if ((Ask 'https://lab.example/').Status -eq '200') { break }; Start-Sleep 2 }
Assert-Path 'upgraded'
Assert-Secure 'upgraded'

Write-Host '--- A rule that sends inspected requests back'
$rule = "/[name='WPShield'].conditions.[input='{LOCAL_ADDR}:{SERVER_PORT}'].pattern"
& $appcmd set config lab -section:system.webServer/rewrite/rules "${rule}:^never$" | Out-Host
Start-Sleep 3; $watch = [Diagnostics.Stopwatch]::StartNew(); $answer = Ask 'https://lab.example/'
Check 'it costs one refused request and not a loop' ($answer.Status -eq '508' -and $watch.Elapsed.TotalSeconds -lt 10) "$(Show $answer) in $($watch.Elapsed)"
Run-Shield enable --site lab
Assert-Path 'repaired'

Write-Host '--- The rule WPShield used to print'
[xml]$document = Get-Content "$root\web.config"
$guard = $document.SelectSingleNode("//rule[@name='WPShield']/conditions")
$guard.RemoveAll(); $old = $document.CreateElement('add'); $old.SetAttribute('input', '{HTTP_X_WPSHIELD_REQUEST_ID}'); $old.SetAttribute('pattern', '^$'); [void]$guard.AppendChild($old)
$document.SelectSingleNode("//rule[@name='WPShield']/serverVariables/set").SetAttribute('value', 'https')
$document.Save("$root\web.config"); Start-Sleep 3
$honest = Ask 'https://lab.example/'; $forged = Ask 'https://lab.example/' @('-H', 'X-WPShield-Request-ID: x')
Check 'it inspects an honest visitor and lets a forged header past, which is why it changed' ($honest.Stamped -and $forged.Status -eq '200' -and -not $forged.Stamped) "$(Show $honest) / $(Show $forged)"
Run-Shield preflight --site lab
Check 'preflight says so' ($script:said -match 'can be skipped by any visitor') ''
Run-Shield enable --site lab
Check 'enable replaces it' ($script:code -eq 0) $script:code
Assert-Path 'replaced'

if ($script:failed) { Write-Host "$script:failed check(s) failed."; exit 1 }
Write-Host 'Every check passed.'
exit 0
