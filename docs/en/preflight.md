# Preflight

`wpshield preflight` checks whether a Windows and IIS host is ready for WPShield to
sit in front of its live sites, and reports every blocker. **It changes nothing** — no IIS setting,
no binding, no rewrite rule, no service, no ACL, no firewall rule.

Run it before anything is installed. Run it again after fixing what it names.

```powershell
wpshield preflight
wpshield preflight --site example-one,example-two --output preflight.jsonl
```

> **It runs from anywhere.** `wpshield.exe` is an ordinary executable, so `cmd.exe`, PowerShell and a
> scheduled task all invoke it the same way. The PowerShell version needed a note here explaining how
> to call the interpreter, which is one of the smaller reasons it moved — see
> [ADR 0003](adr/0003-operator-tooling-in-dotnet.md).

Run it elevated. Without elevation the IIS configuration, the listening ports and the directory
permissions are all partly unreadable, and the answer comes out wrong **in the optimistic
direction** — which is the worst direction for a readiness check. It reports its own lack of elevation as a
blocker for exactly that reason.

## Why this exists

The traffic path in [ADR 0001](adr/0001-production-traffic-path.md) is: IIS keeps ports 80 and 443,
URL Rewrite and ARR send each request to WPShield on a loopback port, and WPShield forwards it back
to a private loopback binding of the same site.

That path has several ways to fail, and they share an unpleasant property: **they fail on the live
site, at the moment the rewrite rule is enabled, with an error that does not say what is wrong.**

- **ARR's server-level proxy switch is off by default.** With it off, a rewrite rule pointing at
  `http://127.0.0.1:10000` does not proxy — it returns **404 for every request**, and nothing in the
  log explains why.
- **ARR does not preserve the client `Host` header by default.** WPShield resolves the site from that
  header and fails closed with **HTTP 421** when it does not match a configured site. With this off,
  the entire site answers 421 the moment the rule goes live.
- **The rewrite rule sends everything to WPShield, and WPShield sends it back to IIS.** If the
  request coming back matches the rule again, it loops.
- **Something else may already own the port.** On a server running dozens of applications, this is
  not hypothetical.

Every one of those is a five-minute fix and a very bad twenty minutes if you find it in production.

## What it checks

| ID | What it answers |
| --- | --- |
| `PRE-001` | Is this session elevated? Blocker if not, because everything below would answer optimistically. |
| `PRE-002` | Windows and .NET versions. |
| `PRE-003` | Is an ASP.NET Core 10 runtime present, or is the self-contained build needed? |
| `PRE-004` | Is IIS installed, is `W3SVC` running, is its configuration readable? |
| `PRE-005` | Is URL Rewrite installed? Without it there is no way in. |
| `PRE-006` | Is ARR installed? URL Rewrite can rewrite a URL but cannot forward a request to another process. |
| `PRE-007` | **Is the ARR server-level proxy enabled?** The silent-404 trap. |
| `PRE-008` | **Does ARR preserve the client `Host` header?** The whole-site-421 trap. |
| `PRE-009` | Is the gateway's loopback port free, or held by WPShield itself? |
| `PRE-010` | Are the candidate private ports free, or already an IIS binding? |
| `PRE-011` | What holds ports 80 and 443? WPShield never binds a public port. |
| `PRE-012` | Site inventory: bindings, physical path, state, whether it looks like WordPress. |
| `PRE-013` | Existing rewrite rules, which the WPShield rule has to be ordered against. |
| `PRE-014` | Does a WPShield service already exist? Then this is an upgrade, not an install. |
| `PRE-015` | The installation directory and its permissions. |
| `PRE-016` | The log directory: **can unprivileged accounts read it?** |
| `PRE-017` | **Which other applications ARR already proxies** — the blast radius of the `PRE-008` and `PRE-022` fixes. |
| `PRE-018` | Catch-all rewrite rules the WPShield rule must be ordered before. |
| `PRE-019` | **Would any part of WPShield sit inside a directory IIS serves?** |
| `PRE-020` | **Can the service account read the Security log?** Membership of Event Log Readers, for the evidence collector. |
| `PRE-021` | **A WPShield rule that any visitor can skip**, because it trusts a header. `wpshield enable` replaces it. |
| `PRE-022` | **Does ARR rewrite redirects?** One from http to https, or from `www` to the plain name, would go round in circles. |
| `PRE-023` | **Would an IP restriction lock out the addresses it allows?** See [below](#pre-023-pre-024-and-pre-025--what-iis-decides-by-the-visitors-address). |
| `PRE-024` | **Would a limit per address count every visitor as one?** |
| `PRE-025` | Rewrite rules that decide by the visitor's address, which will be 127.0.0.1 for everybody. |

`PRE-016` is a blocker rather than a warning. `C:\ProgramData` is the conventional place for a log
directory and its default ACL grants `BUILTIN\Users` read — so a WPShield log holding request paths,
rule hits and client addresses would be readable by every account on a server that runs other
people's applications.

Each status is one of `Pass`, `Warn`, `Blocker` or `Info`, and **every blocker carries a remedy**. A
readiness check that reports a problem without saying what to do about it has moved the problem
rather than solved it.

## `PRE-017` — the fix for `PRE-008` is server-wide

`preserveHostHeader` lives in `applicationHost.config` under `system.webServer/proxy`, which is a
**server-level section with no per-site override**. So the remedy for `PRE-008` changes the `Host`
header that *every* ARR proxy on the machine sends downstream — not only the ones WPShield will use.

On a server hosting one application that is a fair trade. On a server hosting sixty, some of which
are reverse proxies to other processes, it is a change that has to be made deliberately and verified
immediately. `PRE-017` finds those other proxies by looking for rewrite rules whose action is a
`Rewrite` to an absolute `http://` or `https://` URL, in every site, in the applications under one and in the server-wide
rules where ARR writes a server farm, also when you ask about one site with `--site`, and names them — **before** the switch is
flipped rather than after something stops working.

Most reverse-proxied applications want the original `Host` and improve when they get it. Some are
configured around not getting it. Either way it is not a WPShield-only change, and the operator
should know which applications to re-test.

## `PRE-023`, `PRE-024` and `PRE-025` — what IIS decides by the visitor's address

For a site behind WPShield, IIS sees each request twice: from the visitor at the public address, and then from WPShield at the
private one, where it comes from 127.0.0.1. **IP Address and Domain Restrictions** are checked both times.

- **`PRE-023`:** a folder open only to some addresses, `wp-admin` for example, would be closed to those as well. The remedy is to
  allow 127.0.0.1 there too, and keep the rest of the list; the check prints the line to paste. It lets nobody else in, because
  a visitor is still refused at the public address.
- **`PRE-024`:** a dynamic restriction, which limits how much one address may ask for, would count every visitor as one and
  refuse ordinary ones. Turn it off for that site.
- **`PRE-025`:** a rewrite rule that reads `{REMOTE_ADDR}` would see 127.0.0.1 for everybody. Move that decision to the
  restrictions, which are also checked at the public address.

The first two are blockers when you name the site with `--site`, and warnings when you look at the whole server, because that site
may never go behind WPShield. `setup` and `enable` refuse them. The check reads the site, `wp-admin` and every folder that IIS or
the site's `web.config` has settings for; it does not look for a `web.config` in a deeper folder.

## `PRE-018` — ordering against a catch-all

A catch-all `Rewrite` consumes the request before any rule placed after it, so the WPShield rule has
to sit above it. `PRE-018` reports every one it finds, with the match pattern, the rewrite target and
whether `stopProcessing` is set.

**`stopProcessing` decides which of two failures you get, not whether you get one:**

| | What happens to a WPShield rule placed after it |
|---|---|
| `stopProcessing="true"` | It is **never evaluated**. Nothing is inspected, and the site works perfectly. |
| No `stopProcessing` | It still runs — against the **already-rewritten** URL. Every request reaches the gateway as the rewrite target, so the request-path rules see one path forever. |

The second is the worse one, because the log fills with plausible-looking entries describing traffic
that never happened that way.

> [!WARNING]
> **This check used to require `stopProcessing` and a regex catch-all, and a comment in the source
> claimed the WordPress permalink rule "has exactly this shape". It does not.** WordPress writes
> `patternSyntax="Wildcard"` with `match url="*"` and no `stopProcessing` attribute at all. On a
> server with three WordPress sites, `PRE-018` reported nothing — the one rule it exists to find was
> the one it could not see. The wildcard is now a catch-all pattern and `stopProcessing` is reported
> rather than required. There was a second cause: IIS gives a rule's action as a number, and this check and `PRE-017` compared it
> with the word `Rewrite`, so on a real IIS neither ever named a rule. Both are now proved on one, on every pull request.

Catch-all **Redirects** are deliberately excluded. A redirect sends the client away and the follow-up
request is inspected normally, so ordering the WPShield rule after one costs nothing — and flagging
every `Force HTTPS` rule on a sixty-site server would bury the finding that matters.

## `PRE-019` — WPShield is not an IIS application

WPShield is a separate process listening on a loopback port that IIS forwards to. None of it belongs
under a web root, and `PRE-019` refuses to let that pass quietly. It compares the installation path,
the log path and — if a WPShield service is already registered — the directory that service actually
runs from, against `%SystemDrive%\inetpub` and the physical path of **every** IIS site, including the
ones `-SiteName` filtered out. A site nobody asked about serves its directory just as effectively.

It also **looks for the executable directly**, in every served directory and its immediate children.
The first version of this check compared only those three configured paths, and on the server it was
written for it passed while an unpacked copy of the gateway sat in `C:\inetpub\wwwroot\WPShield`
writing its log there. All three inputs were correct; none of them described what was on disk,
because the copy had been unzipped by hand and run from a console, which registers nothing.

Installed under a served directory, three things go wrong at once:

- **`appsettings.Local.json` becomes fetchable over HTTP.** `.json` is in the default IIS MIME map,
  and that file names every host this gateway protects and the private port behind each one.
- **The evidence log sits in the tree IIS hands out.** Today `.jsonl` is not in the MIME map, so it
  is not served. That is a table of extensions, not a security boundary, and it is one `mimeMap`
  entry away from changing.
- **A webshell on any neighbouring site reads all of it** without an HTTP request at all, and learns
  exactly what the shield can and cannot see.

This check exists because it happened. WPShield was unpacked into `C:\inetpub\wwwroot\WPShield` on
the server this project was built for, and wrote its log there for a day before anyone read the first
line of it. `wpshield install` now refuses the same layout outright; `--allow-web-root-paths`
overrides it and warns.

## `PRE-020` — the service account and Event Log Readers

The service records failed Windows logons into the evidence store (ADR 0007), reading the Security
log as `NT SERVICE\WPShield`. That needs the account in the built-in **Event Log Readers** group,
`S-1-5-32-573`. Group membership is a server setting, so preflight reports it and prints the command;
it never adds the account:

```powershell
Add-LocalGroupMember -SID S-1-5-32-573 -Member 'NT SERVICE\WPShield'
Restart-Service WPShield
```

By SID, because the group's name is localized. The restart, because a service reads its group
memberships when it starts. Failed SQL Server logins come from the Application log, which the
account reads without the group, so `PRE-020` does not concern them.

| Situation | Status |
| --- | --- |
| The service is not installed yet | `Info`, with the command for after the install. The account does not resolve until the service exists, so a blocker here would stop `wpshield setup` on something nobody can clear yet. |
| Installed, and a member | `Pass` |
| Installed, and not a member | `Blocker`. The store would record every period as unavailable. |
| Membership could not be read | `Blocker`. "Nobody could look" is not "not a member". |

Once the service exists this is a blocker, so `wpshield setup` stops at step 1 until the account is
added.

## The absence of findings is not a finding

When IIS cannot be read, the script emits `PRE-012` as a blocker saying so, rather than printing an
empty site list. On a readiness check, *"there are no sites"* and *"nobody could look"* must never
render the same way — the first invites you to continue and the second does not.

## What it prints at the end

Two things you would otherwise type by hand, which is where the typos that cause a 421 come from.

**The `appsettings.Local.json` to use**, filled in from the sites it found — hostnames, private
destination ports, and `Mode: Monitor`, because WPShield should observe a real site before it refuses
anything on one. The file is **printed, never written**: it belongs on that server, it is gitignored,
and a read-only script should stay read-only.

`TrustedProxies` is set to `127.0.0.1`, which is the peer address ARR presents. If a site uses HTTPS
the script says why that matters: without it, `X-Forwarded-Proto` is discarded, WordPress sees plain
HTTP behind an HTTPS site, and starts emitting `http://` URLs. That is a redirect loop, not a subtle
degradation.

**The rewrite rule**, including its loop guard:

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

The first condition is the loop guard: what arrives on the site's private address came from WPShield. It looks at the
connection and never at a header, because IIS evaluates the rule before WPShield sees the request and a visitor can write any
header. `PRE-021` names a rule built from the earlier instructions, which did look at one. `wpshield setup --site <name>`
does all of this for one site. [Deployment](deployment.md#6-put-one-site-behind-wpshield)

## The report

With `-OutputPath`, findings are written as JSON Lines in the **same envelope the gateway log and the
triage tool use** — `timestamp`, `level`, `category`, `message`, `state` — so all three are read by
one parser. `Blocker` maps to `Error`, `Warn` to `Warning`, everything else to `Information`.

Like the triage report, every string is escaped into printable ASCII, so nothing recovered from the
host can carry a control character or an escape sequence into whoever reads it.

## What it does not do

- **It does not install anything, or fix anything.** Deliberately. On a server running other people's
  applications, changing an IIS setting should not be a side effect of asking a question.
- **It does not prove the path works.** It proves the preconditions hold. Confirming that the rule
  cannot loop, that `Host` survives the ARR hop, and that `X-Forwarded-Proto` reaches WordPress
  requires sending traffic — that is `scripts/Test-WPShieldIisLab.ps1` and the M1.3 checklist.
- **It does not judge the site's security.** That is
  [`Invoke-WPShieldTriage.ps1`](triage-tool.md), and on a host you have any doubt about, it is the
  one to run first: putting a gateway in front of a site that is already compromised protects the
  route in, not the shells already inside.

## See also

- [ADR 0001 — production traffic path](adr/0001-production-traffic-path.md)
- [Triage tool](triage-tool.md)
- [Operator configuration](operator-configuration.md)
