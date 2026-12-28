# Two plain IIS sites on loopback, 127.0.0.1:8081 and 127.0.0.1:8082, for the tests that put the gateway in front of a real
# IIS (tests/WPShield.Gateway.Tests/IISValidationTests.cs, milestone M1.3).
#
# For the disposable runners of this repository only: it installs IIS and adds two sites, so it refuses to run anywhere else.
# There is no PHP and no WordPress here. The tests ask where a request arrives and what comes back, so each path WordPress
# would answer is a file, and each site says its name in a header.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'For a disposable GitHub runner only.' }

Install-WindowsFeature Web-Server -IncludeManagementTools | Out-Null
$appcmd = "$env:windir\System32\inetsrv\appcmd.exe"
$files = 'index.html', 'wp-login.php', 'wp-admin\index.html', 'wp-content\themes\example\style.css',
    'wp-content\plugins\elementor\assets\js\frontend.min.js', 'wp-json\wp\v2\posts'
$sites = @{ Name = 'wordpress-one.example'; Port = 8081 }, @{ Name = 'wordpress-two.example'; Port = 8082 }

foreach ($site in $sites) {
    $root = (New-Item -ItemType Directory -Force "C:\lab\$($site.Name)").FullName
    foreach ($file in $files) {
        $path = Join-Path $root $file
        New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null
        Set-Content $path "laboratory=$($site.Name)"
    }
    # IIS serves only the extensions it knows: a .php file here is text, and the REST path has no extension at all.
    Set-Content (Join-Path $root 'web.config') @"
<configuration>
  <system.webServer>
    <staticContent>
      <remove fileExtension=".php" />
      <mimeMap fileExtension=".php" mimeType="text/html" />
      <mimeMap fileExtension="." mimeType="application/json" />
    </staticContent>
    <httpProtocol><customHeaders><add name="X-Laboratory-Site" value="$($site.Name)" /></customHeaders></httpProtocol>
  </system.webServer>
</configuration>
"@
    & $appcmd add site "/name:$($site.Name)" "/bindings:http/127.0.0.1:$($site.Port):" "/physicalPath:$root" | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "appcmd did not add $($site.Name)." }
}

Start-Service W3SVC
foreach ($site in $sites) {
    foreach ($file in $files) {
        $url = "http://127.0.0.1:$($site.Port)/" + $file.Replace('\', '/')
        $status = ''
        foreach ($try in 1..30) {
            $status = & curl.exe -s -o NUL -w '%{http_code}' --max-time 20 -H "Host: $($site.Name)" $url
            if ($status -eq '200') { break }
            Start-Sleep 1
        }
        Write-Host "$url $status"
        if ($status -ne '200') { throw "The laboratory does not answer $url by itself: $status." }
    }
}
