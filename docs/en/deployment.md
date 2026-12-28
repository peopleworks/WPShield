# Deployment

How WPShield gets onto a Windows Server host and in front of a live site, and how to take it back
off. Three scripts and four manual IIS steps.

> **WPShield is a research preview and is not approved for production traffic.** The routing steps
> assume a lab site in `Monitor` mode and a rehearsed rollback.

For evidence collection alone, install the service and use [collector-only mode](#collect-without-a-traffic-route).
The gateway stays on loopback during M1 and M2. IIS traffic configuration is a separate manual lab step.

## The shape of it

| Step | Who does it | Why |
| --- | --- | --- |
| `wpshield publish` | build machine | Self-contained `win-x64` build, archived with a checksum. |
| `Invoke-WPShieldTriage.ps1` | server | Is this host already compromised? A gateway in front of an existing webshell protects the way in, not what is inside. |
| `wpshield preflight` | server | Can the traffic path work here? Clear every blocker. |
| `wpshield install` | server | Directories, ACLs, service, least-privilege identity. |
| **IIS: the ARR settings** | **by hand** | Server-wide. See the warning below. |
| `wpshield setup --site <name>` | server | Puts one site behind WPShield: rehearsed, verified and reverted if it fails. |
| **IIS: verify and watch** | **by hand** | Monitor mode, reading the log, before anything blocks. |
| `wpshield uninstall` | server | Reverses the install. **Not** a rollback on its own. |

Nothing here touches IIS by itself. `wpshield setup` and `wpshield enable` change one site, the one you name, and put it back
if it stops answering ([ADR 0005](adr/0005-putting-wpshield-in-the-path.md)). Server settings, certificates, DNS and firewall
rules stay yours, because on a shared host they affect applications that have nothing to do with WPShield.
`Test-WPShieldScripts.ps1` fails the build if an IIS-writing cmdlet appears in any script.

## 1. Build

```powershell
wpshield publish
```

Produces `artifacts\wpshield-<version>-win-x64-RESEARCH-PREVIEW-NOT-FOR-PRODUCTION\`, the same as a
`.zip`, and a `.sha256` beside it. Verify the checksum after copying — a file that arrives damaged is
not a hypothetical.

**Self-contained, deliberately.** A framework-dependent build is smaller and works wherever the
matching runtime is installed. This publishes self-contained anyway, because the host WPShield is
written for is a shared one: a server running dozens of unrelated applications, where somebody
else's patch to the shared runtime should not be able to stop the security gateway.

**Not trimmed.** Trimming would cut the size substantially and would also silently remove types that
configuration binding and dependency injection resolve by reflection. A gateway that fails to start
at 3am because a trimmer removed a binder is worse than a large directory.

The publish refuses to produce an artifact containing `appsettings.Local.json`, and deletes the
output if it finds one. That file carries real hostnames and topology and must never enter a
deployment package.

It also refuses a directory where the gateway or `wpshield.exe` would find a library of another
release than it was built with, or an older patch of it
([ADR 0003, amendment 1](adr/0003-operator-tooling-in-dotnet.md)). The two share one copy of each
file, and a dependency that moves only one of them to a new release leaves it with a copy it cannot
load, or the other with one it was never tested with, while every test passes. The refusal names the
files. Answer it by moving the dependency for both programs or holding it back, never by installing
the directory.

## 2. Triage first

If there is any doubt about the host, run [the triage tool](triage-tool.md) before anything else.
Putting a gateway in front of a site that is already compromised protects the route in — it does
nothing about the shells already on disk, and it does not remove an intruder who has moved outside
the web root.

## 3. Preflight

```powershell
wpshield preflight --output preflight.jsonl
```

Read-only. Clear every blocker before continuing, and re-run until there are none. See
[preflight](preflight.md) for what each check means. It ends by printing the `appsettings.Local.json`
to use, filled in from the sites it found.

## 4. Install

Preview first. `--dry-run` prints the steps without applying changes and works without elevation.

```powershell
wpshield install --path C:\staging\wpshield --dry-run
```

Then, elevated:

```powershell
wpshield install --path C:\staging\wpshield --config C:\staging\appsettings.Local.json
```

`--path .` and a path that ends in `\` are fine. The package must be in a folder of its own, outside the installation.

What it does:

- **Refuses to run if `--install-path` or `--log-path` is inside a directory IIS serves**, before it has
  created, copied or registered anything. `--allow-web-root-paths` overrides it and warns.
- Creates `C:\Program Files\WPShield`, `C:\ProgramData\WPShield\logs` and
  `C:\ProgramData\WPShield\evidence`, the evidence store's directory (see
  [the evidence collector](#the-evidence-collector-and-event-log-readers) below).
- Copies the build, and the operator configuration if you pass one.
- **Writes the log path into `Logging:File:Directory` in the installed `appsettings.json`.** Creating
  and hardening a directory the gateway was never told about hardens nothing; it only reports that it
  did.
- Registers a service named `WPShield`, and only ever that one.
- Gives it the **virtual account `NT SERVICE\WPShield`** — no password to store anywhere, no account
  to manage, and a per-service identity that can be named in an ACL.
- Replaces the permissions on all three directories with three entries: SYSTEM and the local
  Administrators group get full control, the service account gets **read and execute** on the
  program files and **modify** on the logs and on the evidence store. Inheritance is disabled and the
  inherited entries are discarded rather than copied, because copying them keeps exactly the broad
  access this removes.
- Configures the service to restart itself after a crash: 5s, 15s, 60s.

**Over a service that already exists** it also:

- **Sets the account, whatever the service was.** A service allowed to interact with the desktop can only run as
  LocalSystem, and Windows refuses the new account with error 87. The install clears that permission in the same step.
- **Makes it start with Windows,** when it was disabled or manual, and says what it was.
- **Keeps your configuration.** If `--config` brings a different `appsettings.Local.json`, the one that was there stays
  beside it as `appsettings.Local.json.<UTC time>.bak`.

`wpshield status` shows the account, when the service starts and where it is installed.

Principals are granted by well-known SID, not by name. `BUILTIN\Administrators` is
`BUILTIN\Administradores` on a Spanish Windows, and a script that grants by name silently grants
nothing there.

The installer starts the service only with `--start` and a local configuration in place. That
configuration can select collector-only operation or name the lab sites for the gateway.

### Why the log directory permissions matter

`C:\ProgramData` grants `BUILTIN\Users` read by default. A WPShield log carries request paths, rule
hits and client addresses, so on a server running other people's applications that default would
make it readable by every account on the box. `PRE-016` reports that condition; the install must not
be the thing that creates it.

### Why the installer writes the path as well as hardening it

For one release these two steps disagreed. The installer created `C:\ProgramData\WPShield\logs`,
removed inheritance, granted the service account **modify**, and printed `Logs to:
C:\ProgramData\WPShield\logs`. It never told the gateway. The gateway read `Logging:File:Directory`,
which shipped as the relative `logs`, resolved it against its content root and tried to write beside
its own binaries — the directory this same installer deliberately leaves **read and execute** for
that account. Every write failed. The failure was announced on standard error, which a Windows
service has no console for.

A by-the-book installation produced no evidence at all and said nothing about it. The operator had
been told, on screen, that the log was in a hardened directory.

Two things changed. The installer writes the path it hardened into the configuration the gateway
reads, and the gateway **refuses to start** when it cannot write there. `Test-WPShieldScripts.ps1`
now asserts that the installer's `-LogPath` default and the shipped `Logging:File:Directory` name the
same directory, and exercises the edit against a real copy of the shipped file.

### The evidence collector and Event Log Readers

The service continuously records **failed Windows logons**, **failed SQL Server logins**, **IIS W3C
evidence** and **host facts** into the local evidence store of
[ADR 0007](adr/0007-local-evidence-store.md),
`C:\ProgramData\WPShield\evidence\wpshield-evidence.db`. It runs inside the gateway's process,
because there is one WPShield service. On start it catches up from the Windows logs since the last
Security-log record it stored (at most the raw retention, 14 days by default) - so the days of 4625s
a denied Security log could not give it are read once access is granted - then follows them live,
writes every two seconds, prunes hourly, and records **coverage**: which periods it read, which it
could not, and why. A quiet period and an unrecorded one never look alike.

Stored history never restores a block. The live logon decision engine remains in Monitor. The IIS
and host-fact readers write evidence only.

Failed SQL Server logins (event 18456, from every Database Engine instance on the host) come from
the **Application log**, which the service account reads without joining any group, and only from
the network: a login from the host itself is not read. They keep a coverage of their own
(`sql-logons`), so an unreadable Application log is SQL Server's gap, retried every minute, and never
stops Windows logon collection. An instance writes 18456 only while its login auditing records
failed logins, which is SQL Server's default; WPShield never changes that setting, and `wpshield host sql`
says whether [each instance writes them](host-facts.md#does-sql-server-write-its-failed-logins).
[ADR 0009, amendment 3](adr/0009-deciding-what-to-block.md)

To read Security event 4625, add the service account to **Event Log Readers** from elevated
PowerShell. The SID works on every Windows language. **Do not run the service as an administrator:**
it also runs the gateway.

```powershell
Add-LocalGroupMember -SID S-1-5-32-573 -Member 'NT SERVICE\WPShield'
Restart-Service WPShield
```

The restart matters: a service reads its group memberships when it starts. Until then the collector
records every period as `unavailable` with the reason `access-denied`, and says so in the log with
the command above. `wpshield preflight` reports the membership as `PRE-020`, a blocker once the
service exists.

On the Windows 11 PC checked, this group can also read the **Remote Desktop session log**, which the
decision engine uses to tell a real session from an attacker's connection. When it cannot use that
log, every connection counts as a session and `wpshield decisions` says why:

- `access-denied`: the service cannot read the log.
- `log-too-short`: the log does not reach back to when Windows started, usually because it is too
  small. An administrator can enlarge it, here to 16 MB. Records already overwritten do not come
  back, so this helps from the next restart of Windows. WPShield never changes it:

```powershell
wevtutil sl Microsoft-Windows-TerminalServices-LocalSessionManager/Operational /ms:16777216
```

The [automatic refresh of the web block list](operator-reference.md#keep-the-web-block-list-up-to-date-by-itself) reads the
same log. It only needs the log to reach back as many days as the list does (`proposals.web_days`, 7), so a larger log helps
it within a week, with no restart.

The collector never creates its directory: one it created would inherit `C:\ProgramData`'s
permissions, which let every local user read it. If the directory is missing it logs one warning
naming `wpshield install` and stays idle until the service restarts. A failure of the store or of a
log subscription is logged and retried with a back-off; it never stops the gateway.

Set `Evidence:Enabled` to `false` to turn collection off. `Evidence:Path` changes the database
location. [Operator configuration](operator-configuration.md#evidence-store)

#### Optional IIS read grants

Without these the service cannot say which sites exist or read their W3C logs, and `wpshield web` stays empty.
`wpshield install` prints this block and never runs it. It gives the service read access, by SID, to the IIS
configuration and to the log folder of every site. Review it, then paste it whole in an elevated PowerShell. It works in
Windows PowerShell 5.1 and in PowerShell 7.

```powershell
$wpSid = ([System.Security.Principal.NTAccount]'NT SERVICE\WPShield').Translate([System.Security.Principal.SecurityIdentifier]).Value
$wpConfig = "$env:windir\System32\inetsrv\config"
icacls $wpConfig /grant "*${wpSid}:(RX)"
icacls "$wpConfig\applicationHost.config" /grant "*${wpSid}:(R)"
icacls "$wpConfig\redirection.config" /grant "*${wpSid}:(R)"
$wpSites = ([xml](Get-Content "$wpConfig\applicationHost.config" -Raw)).configuration.'system.applicationHost'.sites
$wpDefault = if ($wpSites.siteDefaults.logFile.directory) { $wpSites.siteDefaults.logFile.directory } else { '%SystemDrive%\inetpub\logs\LogFiles' }
$wpFolders = foreach ($site in $wpSites.site) { $root = if ($site.logFile.directory) { $site.logFile.directory } else { $wpDefault }; Join-Path ([Environment]::ExpandEnvironmentVariables($root)) "W3SVC$($site.id)" }
$wpFolders | Where-Object { Test-Path $_ } | ForEach-Object { icacls $_ /grant "*${wpSid}:(OI)(CI)RX" }
```

Then `Restart-Service WPShield`, to see the result at once instead of within 15 minutes.

- **The first `icacls`, on the folder, is needed.** IIS watches its configuration folder while it reads the files in it.
  With the two files alone it does not refuse the service: it never answers. Measured on Windows Server 2022 and 2025.
- **`applicationHost.config` describes every site on the server.** Microsoft keeps it for administrators. A password in it
  is encrypted, but names, paths and bindings are not.
- **For fewer sites,** leave out the last four lines and grant `(OI)(CI)RX` on each `W3SVC<id>` folder you choose.
- **A site added later** needs its folder granted too. The command center says so by itself, with the lines for that site to
  copy; `wpshield web` prints the same lines. Running the whole block again works too.
- **A site you leave unread on purpose:** add its name to `http.unwatched_sites` in **Settings**. It stops asking for
  attention and stays listed as not read.
- **A shared configuration** lives in another folder, and the service needs read access there too.


The service records uncovered logs and unavailable facts with a reason. Use the recorded statuses
to verify the effect of each grant. Facts that need wider access, such as a complete IIS posture
audit, can be read with elevated validation. [Expected access by fact and sensor](adr/0013-host-facts-and-the-command-center.md#amendment-1-the-service-collects-everything)

### Collect without a traffic route

For a new installation that only collects evidence, place this in the installed
`appsettings.Local.json`. On a lab installation already forwarding through WPShield, disable the
WPShield IIS rewrite rules and verify the sites serve directly before switching modes.

```json
{
  "Evidence": {
    "Enabled": true,
    "CollectorOnly": true
  }
}
```

Start the service, or restart it to load the setting. The service keeps its loopback listener,
and `/_wpshield/health/ready` reports `sites: 0`. Collector-only mode disables every traffic route,
including the shipped example sites. Use `wpshield attacks`, `wpshield web` and `wpshield host`
from an elevated prompt to check recorded evidence and coverage. Skip the manual binding and rewrite
steps for collection alone.

### Validate collection in the foreground

Use the same collector in an elevated prompt to validate or troubleshoot reads. Keep the service
stopped for this run. Where IIS already forwards through WPShield, disable the WPShield rewrite
rules and verify direct service before stopping WPShield.

```powershell
wpshield evidence collect
wpshield evidence collect --store D:\evidence\wpshield-evidence.db
```

It stops on Ctrl+C, after writing what it buffered. It refuses to run while the `WPShield` service is
running, because the service is the evidence writer, and refuses when the store's directory does not
exist. A `--store` elsewhere must be in a directory restricted the same way; it is never created.

## 5. Confirm it listens before changing IIS routing

```powershell
Start-Service WPShield
Invoke-WebRequest http://127.0.0.1:10000/_wpshield/health/ready -UseBasicParsing
```

If the health endpoint does not answer, diagnose the service before any routing change.

## 6. Put one site behind WPShield

```powershell
wpshield preflight --site "<name>"
wpshield setup --site "<name>" --destination-port 8081 --dry-run
wpshield setup --site "<name>" --destination-port 8081
```

`setup` works on the one site you name. It writes the site into WPShield's configuration, restarts the WPShield service so
that it reads it, and asks the running gateway for the site on a private port **while every visitor still goes straight to
IIS**. Only if that works does it add the rewrite rule. Then it requests every public address of the site, checks that the
answer came through WPShield and that a forged header does not get past it, and reverts everything if one of them fails.

Once the five steps pass, a dry run included, `setup` prints the site's audit: the same report as
`wpshield audit --site "<name>"` ([Audit](audit.md#seen-from-one-site)), about the site's pool, folder and PHP and the server
settings it runs under. It only reads, it records nothing, and whatever it finds, the result of `setup` is the result of the
five steps. Every remedy in it is a change you make by hand.

Three settings of ARR are for the whole server, so they stay yours to change: the proxy on, **Preserve client Host header**
on, and **Reverse rewrite host in response headers** off. `preflight` says which one is missing, and `setup` stops. So does the translation in `wp-config.php`, which is the site's own source.

What it does, step by step, for when you would rather do it by hand:

**a. Add a private loopback binding** to each site, on the destination port from your configuration
— `127.0.0.1:8081`, `127.0.0.1:8082`. This is what WPShield forwards to.

**b. Enable `preserveHostHeader`, and leave redirects alone.**

```powershell
Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' `
  -Filter 'system.webServer/proxy' -Name 'preserveHostHeader' -Value $true
Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' `
  -Filter 'system.webServer/proxy' -Name 'reverseRewriteHostInResponseHeaders' -Value $false
```

Without the second line ARR puts the visitor's own address in the place of whatever address a site redirects to. From http to
https, or from `www` to the plain name, the browser goes round until it gives up. `PRE-022` reports it.

> **This is server-wide.** `system.webServer/proxy` lives in `applicationHost.config` and has **no
> per-site override**, so this changes the `Host` header that *every* ARR proxy on the machine sends
> downstream — not only the ones WPShield uses. The second setting stops ARR from editing their redirects. `PRE-017` lists the other proxies by name. Test each
> of them immediately after the change, not the next day. Reverting is the same two lines with the opposite values.

**c. Allow the variable the rule sets.** In IIS Manager: the site, URL Rewrite, View Server Variables, add
`HTTP_X_FORWARDED_PROTO`. IIS keeps that list in `applicationHost.config`, under the site's own location. Written in the
site's `web.config` it gives an HTTP 500 on every page, because the section is locked there by default.

**d. Add the rewrite rule**, to each site, with that site's own private port in the first condition:

```xml
<rule name="WPShield" stopProcessing="true">
  <match url=".*" />
  <conditions>
    <add input="{LOCAL_ADDR}:{SERVER_PORT}" pattern="^127\.0\.0\.1:8081$" negate="true" />
    <add input="{CACHE_URL}" pattern="^(https?)?" />
  </conditions>
  <serverVariables>
    <set name="HTTP_X_FORWARDED_PROTO" value="{C:1}" />
  </serverVariables>
  <action type="Rewrite" url="http://127.0.0.1:10000/{R:0}" />
</rule>
```

**Order it first.** A rule with `stopProcessing="true"` and a `.*` match swallows every request
before any later rule is evaluated, and **the WordPress permalink rule has exactly that shape**. Put
the WPShield rule below it and it never runs — and the failure is silent: the site works perfectly
and nothing is ever inspected. `PRE-018` reports which sites have one.

The first condition is the loop guard: what arrives on the site's private address is what WPShield sent, so it goes to the
site. **Never decide that by a header.** IIS evaluates this rule before WPShield sees the request, so a visitor could write
the header and skip inspection; the rule this document showed before did exactly that. If you built one from it, `PRE-021`
names it and `wpshield enable --site "<name>"` replaces it. The gateway also refuses, with a 508, any request that arrives
with its own header, so a guard with the wrong port costs an error and never an endless loop.

The second condition takes the scheme the visitor used and must stay last, because `{C:1}` is what the last condition matched.

### Good to know before the first site

- **The site sees 127.0.0.1 as everybody's address.** The visitor's is in `X-Forwarded-For`, which WPShield writes itself and a
  visitor cannot forge. A security or statistics plugin has to be told to read it, or **it may block 127.0.0.1, and with it
  every visitor**. Do this before `setup`: look for "how does the plugin get IPs" or "behind a proxy" in its settings.
- **An IP restriction in IIS needs 127.0.0.1 too,** or it closes to the addresses it allows. `PRE-023` prints the line, and
  `setup` refuses until it is there ([why](preflight.md#pre-023-pre-024-and-pre-025--what-iis-decides-by-the-visitors-address)).
- **Uploads larger than `Gateway:MaximumRequestBytes` (6 MiB) get a 413, in Monitor mode too.** Try the site's largest upload.
- **The site must know its names.** WPShield answers 421 to a name that is not in its configuration; `setup` adds every name
  the site has in IIS.
- **Adding a site restarts WPShield, and an upgrade stops it for the copy.** The sites already behind it answer an error
  meanwhile, so choose a quiet moment, or `wpshield disable` each one first.
- **An encoded slash arrives as a slash.** IIS decodes the path before proxying it, so `/a%2Fb` reaches the site as `/a/b`.
- **A folder asked for without its slash keeps https.** IIS answers `/wp-admin` with a redirect to `/wp-admin/` that it writes
  with the scheme of the connection it was asked on, which behind WPShield is the private `http://`. The gateway gives the
  visitor's https back to that redirect, the same address with the slash added, and to no other: a redirect the site writes
  leaves as it was written, to `http://` included. A rewrite rule or a program that builds its own addresses from `{HTTPS}`,
  `{CACHE_URL}` or the connection sees `http` behind WPShield, and has to take the scheme from `X-Forwarded-Proto`, as
  `wp-config.php` does.
- **Each request appears twice in the site's IIS log,** the second time from 127.0.0.1. That address never enters the web
  block list, but the counts of `wpshield web` for that site include both.

## 7. Watch it in Monitor mode

`Monitor` is the default and it should stay that way for as long as it takes to believe the log.
WPShield forwards everything and records what it would have refused. Read
`C:\ProgramData\WPShield\logs`, look for anything that would have been blocked and should not have
been, and only then consider `Block` — one site at a time.

## Rolling back

**This is the part to read before you need it.**

Once the rewrite rule is live, **stopping the service does not bypass WPShield — it takes the site
down.** IIS keeps forwarding every request to a loopback port with nothing behind it, and every
visitor gets an error.

**The bypass is the rewrite rule.** Disable it and traffic goes straight to the site again, whatever
state the service is in. That is the control to reach for, and it is the one to rehearse.

| Situation | Do this |
| --- | --- |
| WPShield is blocking something it should not | Set the site to `Monitor` and restart the service. |
| The gateway is misbehaving and you need the site back now | **Disable the rewrite rule.** |
| Something else broke after the ARR settings | Disable the WPShield rules first, then set them back and investigate. |
| Removing WPShield for good | Disable the rules, confirm the sites serve, then `wpshield uninstall`. |

## Uninstalling

```powershell
.\scripts\wpshield uninstall -WhatIf
.\scripts\wpshield uninstall --remove-files
```

It **refuses to run** while it can still see an enabled WPShield rewrite rule, and equally refuses
when it cannot read the IIS configuration at all — because "nobody could look" is not "there is
nothing there", and on an uninstall that difference decides whether the site stays up. `-Force`
overrides, for when you have confirmed the rule is disabled or the site is already down.

Logs are **kept** by default. They are the record of what the gateway saw, and an uninstall during
an incident is the worst moment to delete evidence. Pass `--remove-logs` when you mean it.

The **evidence store is always kept**, and the uninstall says so: there is no flag to remove it. It is
the record of what happened, for the same reason as the logs. Delete
`C:\ProgramData\WPShield\evidence` by hand if you mean to. The service account's membership in
Event Log Readers is not changed either; remove it yourself if you added it.

The virtual account disappears with the service; there is no account left behind. The IIS bindings
and rules you added by hand are still there — remove those yourself if the gateway is not coming
back.

## What is still open

`ROADMAP.md` M6 tracks the rest: signed releases, and bilingual release notes. The install is
unsigned, which is why it ships with a checksum instead.

## See also

- [Preflight](preflight.md) — clear every blocker before installing.
- [Triage tool](triage-tool.md) — is this host already compromised?
- [ADR 0001 — production traffic path](adr/0001-production-traffic-path.md) — why the path looks like this.
- [Operator configuration](operator-configuration.md)
