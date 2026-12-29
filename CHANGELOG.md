# Changelog

All notable changes to WPShield are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) with one addition — a `Known limitations`
section, because in a research preview what a change does not yet cover matters as much as what it
changes — and the project will follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) once it reaches its first release.

WPShield has **not** been released yet. A version heading below names the packages built from
`main` at that point; it is not a GitHub release, and none of it is approved for production traffic.
See [ROADMAP.md](ROADMAP.md) for the milestones that must complete first.

## [Unreleased]

### Added

- **The analyst compares a period with the one just before it** (ADR 0010, amendment 16). Asked whether things had
  improved over the last week, it set the last 7 days beside the last 24 hours, because the web tools take only a named
  range. `web_summary` now carries `previous_period`: the same counts for the window of the same length that ends where
  its counted hours start, with that window's own coverage and, for every site ranked now and the most attacked then,
  what was read of its log. Where `retention.aggregate_days` already pruned the hourly counts, it says so instead of
  showing zero. Every analysis compares a number only where both periods were recorded, and names something the operator
  did as the cause only where the evidence shows it. A guided question, **Have we improved?**, asks for it over a range.
  No new tool and no new parameter, and nothing new leaves.
- **The command center says whether the mail is leaving** (ADR 0017, amendment 2). A changed mailbox password or a task that
  no longer runs ended the mail of `wpshield notify`, and the mailbox showed what it shows on a quiet day. The WPShield tile now
  has a **Mail signal** line, and when no mail leaves a line above the tiles says why, in words. It reads what the runs wrote
  down and never the password. Where nobody set the mail up, it says so and asks for nothing.
- **The audit seen from one site, and setup ends with it** (ADR 0013, amendment 6). `wpshield audit --site <name>` runs
  the same checks over the same reading and keeps what concerns that site: the pool of its root application, its folder,
  whether PHP runs there, any site that answers any host name and contains its folder, and the FTP folders it overlaps,
  with the server settings it runs under. It records nothing, because one site is not the server's posture, and refuses
  `--store`. `wpshield setup` prints it once its five steps pass, a dry run included; it only reads, and its findings never
  change setup's result. A new check, `AUDIT-011`, warns about application pools that serve more than one web site: they
  run as one identity, so no folder permission keeps those sites out of each other's files. It joins the posture and reaches
  the analyst through `iis_posture`, as a count. **Upgrade:** a posture recorded by an earlier build has no result for
  `AUDIT-011`, so the verdict reads unknown until an administrator runs `wpshield audit` once.
- **The audit reads the Windows settings that decide what one compromised site hands over** (ADR 0013, amendment 5).
  `AUDIT-008` says how Windows keeps and sends passwords: WDigest keeping clear-text passwords in memory is critical, LM
  hashes and LM or NTLMv1 responses are warnings. `AUDIT-009` warns about the old protocols the server accepts: SMB 1, and
  SSL 3.0, TLS 1.0 and TLS 1.1 on the server side, which every https binding offers unless it turns them off itself.
  `AUDIT-010` says whether LSA protection is set to start with Windows, as information. They are read from the registry, for
  reading only, and a value that is not set is judged by the documented default of the running Windows build; outside
  Microsoft's table, or unreadable, it is a warning, never a pass. Every remedy is a change made by hand, and starts with
  finding out who still depends on the old behaviour. A Windows Server 2016 to 2025 nobody changed gets the `AUDIT-009`
  warning, because it accepts TLS 1.0 and 1.1. The analyst's daily review calls its row **IIS and Windows settings**.
  **Upgrade:** a posture recorded by an earlier build has no result for the new checks, so the verdict reads unknown ("not
  every check has a result") until an administrator runs `wpshield audit` once.
- **Cloudflare is never on the web block list, and code in a path is** (ADR 0014, amendment 11). Every visitor of a site behind
  Cloudflare shares its addresses, so the list now refuses them and says why; one already in your rule leaves it the next time
  the list is applied. The new rule `IIS-PATH-003` scores 100 for source code in an ASP.NET cookieless path, the shape of the
  attack on CVE-2026-142748, so an address that sends two distinct ones enters the list, and the gateway refuses it in Block mode. Findings
  already stored keep their old score. The rule does not replace Microsoft's updates.
- **Which routes fail, and with which IIS code** (ADR 0011, amendment 3). **Attacks → Web → Failing routes** lists the routes
  a site answered with an error, server errors first, with the status and substatus (`500.30`), what Microsoft documents
  about it, a count and the last time. `wpshield web`, its Markdown report and `--json` carry the same, and 2xx and 3xx are
  counted apart. A kept address also shows where it got errors. Numbers and identifiers in a path are replaced by `{n}`
  and `{id}` before anything is stored, and a scan of missing pages cannot push a broken page off the list. The analyst
  has a new guided analysis, **What is failing**; it gets codes and counts, and the routes only with
  `mcp.detailed_records`. **Upgrade:** this is schema 4. Install the service first, then the desktop, and keep
  the tasks `WPShield web refresh` and `WPShield notify` disabled until both are updated.
- **WPShield says when an IIS site is not being read** (ADR 0017, amendment 1). A site added after the installation has a log
  folder the service may not read, and that was shown only to somebody who looked at that site. Now the command center says
  how many sites are not being read, which, and why, with the lines that grant the access ready to copy; `wpshield web`
  prints the same lines, for the refused folders only; and `wpshield notify` mails the number, and nothing else, when it goes
  up and once when none is left. A site with no requests yet raises nothing, and an IIS configuration that cannot be read is
  said to be unknown, never zero. `http.unwatched_sites` names the sites you leave unread on purpose. The analyst sees the
  same numbers.
- **A bare signal by mail** (ADR 0017). `wpshield notify` mails you through your own mail server when a Remote Desktop
  logon follows 5 or more failed attempts, when WPShield stops recording or records again, when the task
  `WPShield web refresh` needs you, and once a day with the counts of the last 24 hours. A mail says what kind of thing
  happened and how many times, in UTC: never an address, an account, a site, a weakness or a link, and its headers name
  nothing about the computer. A count nobody could take reads "not recorded", never zero. `notify setup` keeps the
  settings and the password encrypted for the machine in `%ProgramData%\WPShield\notify`, a folder only SYSTEM and
  Administrators can open, and every run checks that before reading. Mail goes out over TLS only, with the certificate
  checked; a server without TLS is refused before the password is sent. `notify task` prints the line that creates the
  task `WPShield notify` (SYSTEM, every 15 minutes), which you run yourself. At most 4 mails an hour and 24 a day. The
  analyst knows the signal exists and that it cannot see it. New dependencies: MailKit and
  `System.Security.Cryptography.ProtectedData`, both MIT.
- **The web block list can stay up to date while WPShield is closed** (ADR 0016, amendment 1). With the automatic refresh
  on, **Attacks → Web block list → Apply now…** shows a PowerShell line that creates the scheduled task
  `WPShield web refresh`, which runs `WPShield.Desktop.exe --refresh-web-list` as SYSTEM every 15 minutes: the same
  refresh as the open desktop, once, with no window, ending with a code Task Scheduler keeps as its last result. You run
  the line yourself; WPShield never creates, changes or removes a task. It is offered, and each run goes on, only when
  nobody but administrators can change the program, its folder and every folder above it; a task over a folder others
  can change is shown in red with the line that removes it. The window reads the task back and says how its last run
  ended. The CLI, the MCP server and the analyst say that they cannot see the task.
- **A Remote Desktop logon after many failures is flagged** (ADR 0013, amendment 3). A logon or reconnection from an
  address that failed to log on to Windows 5 or more times in the 24 hours before it turns **Remote Desktop logons after
  failures · 7 days** red in the command center's Logon attacks tile, is marked in `wpshield host sessions`, and is
  critical in the analyst's daily review (`rdp_sessions` gains `after_failures`). The remedy is a person's: was it you?
  If not, change that account's password and look at what changed since. It is read from the stored evidence, never
  stored, never reaches the decision engine, and says unknown, never none, when the day before a logon was not
  recorded whole. It matches the address, not the account.
- **The web block list keeps itself up to date** (ADR 0016, stage 1). **Attacks → Web block list → Apply now…** has a new
  choice: the open desktop then applies the list every 15 minutes, on TCP 80 and 443 only. It is off until you pick it.
  - **The confirmation lists your sites first** and says what to check: a site behind a CDN or a proxy must be in
    `http.proxied_sites`.
  - **With a doubt it changes nothing** and the last list stays: a rule changed by hand, something it cannot read, no log
    being read, or more than 200 new addresses at once. An address somebody logged on from by Remote Desktop waits for you.
  - **The command center says whether it works.** The **Web** tile has an **Automatic block** line, and a red line at the top
    says why when it needs you.
  - **It runs only while WPShield is open as administrator.** Disconnecting Remote Desktop leaves it open; signing out or
    restarting Windows closes it, and the last list keeps blocking.
  - `wpshield proposals --web`, its JSON and the analyst say whether it is on, and never that it is working.
- **The daily review** (ADR 0010, amendment 12). One page to read every day: what is most critical on the whole server in the
  last 24 hours, not only who attacks it. **Daily review** in the command center, or `wpshield analyst daily`.
  - **The same eight areas every day,** each critical, attention, fine or unknown, so two days can be compared. Fine needs a
    current and complete reading, and the number of attacks is never critical by itself.
  - **The AI analyst tile says when the last one was made,** and whether it was partial.
  - In the desktop nothing is sent until you press **Send**. It is a model's opinion, and it changes nothing.
  - For assistants, `host_inventory` takes `all`: accounts, services and tasks in counts with what changed. No new tool.
- **A warning when SQL Server writes no failed logins** (ADR 0013, amendment 2). An instance whose login auditing is off looks
  like one nobody attacks, because it leaves nothing for WPShield to read. The service now reads the setting of every
  instance, every 15 minutes, and never changes it.
  - **`wpshield host sql`** shows each instance and how to correct the setting by hand. SQL Server applies it only when it
    restarts, which disconnects every application.
  - **Protection, Attacks, the command center and `wpshield attacks`** say it. The **SQL Server logins** chip is green only
    when every running instance writes its failed logins, or none runs. **It was green before on a server whose SQL Server
    wrote nothing.** A setting nobody could read is amber, never green.
  - **The analyst** hears it beside the coverage, in counts, and never calls a SQL Server like that quiet. A new guided
    question, **Blind spots**, asks what WPShield could not see. No new tool, and an instance's name never leaves.
- **Apply the web block list with a button** (ADR 0015, amendment 1). **Attacks → Web block list → Apply now…** puts the
  list into your `WPShield web` rule after a confirmation, with no script to save and run.
  - **The confirmation shows who enters and who leaves.** An address that leaves can reach your sites again.
  - **It never leaves a rule that blocks everybody.** Windows keeps an empty list as every address, so the new rule is
    built and checked first, the old one is removed, and the new one is added and read back. If that fails, your sites
    stay open or your earlier rule comes back, and the window says which.
  - The rule stays on or off, as you left it. The script and the switch to copy are still there.
  - **This widens a rule of the project:** the desktop's one exception to "firewall changes stay manual" now covers this
    list too. The service, the CLI, the MCP server and the analyst still cannot change the firewall.
  - **The analyst** names the button.
- **Attacks by site** (ADR 0011; ADR 0010, amendment 10). **Attacks → Web → Attacks by site** shows which IIS sites are
  attacked most, how and when: one row per site and one cell per hour or UTC day.
  - **No data is never a zero:** a log nobody read is hatched, and a period read in part is outlined.
  - **`PHP 2xx` (`WEB-OBS-001`) has its own column,** outside the total, because one can matter more than a thousand
    signals. A site that only has that comes before the quiet ones.
  - Double-click a site to see its addresses, or right-click to ask the analyst about it.
  - **The analyst** can now say which sites were attacked most and which attacks a site answered, and can ask the web tools
    about one site. `web_summary` gains `attacked_sites`, `php_files_that_answered` and `counted_only`, and there is a
    guided question, **Most attacked sites**. No new tool, and nothing new leaves the host.
- **Block an attacker from the desktop with a right-click** (ADR 0015). In Attacks, Web, Web block list and Networks, **Block in the firewall…**, **Block its network…** and **Remove my block…** create or remove one inbound block rule in your Windows Firewall, in group `WPShield`, after a confirmation.
  - **This changes a rule of the project:** firewall changes stay manual except for this action. The service, the CLI, the MCP server and the analyst still cannot change the firewall, and a test enforces it.
  - It refuses your allow-list, this host, private ranges, anything wider than a /24 or a /64 and any target with an open Remote Desktop session, checks again when you confirm, and blocks nothing when one of those cannot be read. It warns when somebody logged on by Remote Desktop from there.
  - It reads the rule back after writing, removes one that is not exactly what was asked, and marks the row at once.
  - **The analyst:** it names the menu when a block is worth making, never writes the command, and has a new guided question, **What to block next**.
- **The Type column says what was attacked:** `RDP`, `SQL`, or `RDP or SMB` when Windows logged type 3 and nothing tells them apart. It used to show the logon type's number. Remote Desktop's own record (140) is what confirms `RDP`.
- **The web block list in the desktop and the analyst** (ADR 0014, amendment 9; ADR 0010, amendment 8).
  - **The desktop:** **Attacks → Web block list** shows the list `wpshield proposals --web` prints, read live when the
    tab opens and on Refresh, never on the live tick. It has the rule's state (red when it blocks every address),
    the counts and every address with its state and refusal reason.
  - **Save script…** reads the list again and saves the CLI's script, word for word except the header lines that say
    how it was saved. **Copy: switch off / on** copies
    the switch. Nothing runs: the tab joins the proposals source scan.
  - **The analyst:** `web_summary`, `web_top_sources` and `address_report` say where each address stands, from the
    store only, with no new tool. A guided question, **Web block list**, asks for it, and the prompt names
    `wpshield proposals --web` and never writes the firewall command.
- **SQL Server logins** (ADR 0009, amendment 3; ADR 0007, amendment 2). The WPShield service records failed SQL Server logins from the network - event 18456 in the Application log, from every Database Engine instance - beside failed Windows logons, and its decision engine counts them in Monitor. An address's failures add up across both services, while an account belongs to its service: the SQL Server login `sa` and a Windows account `sa` are two accounts. Each attempt keeps the login, a reason code and the address, never the reason text, because SQL Server writes the requested database into it. A login from the host itself is not read. Their coverage is their own (`sql-logons`): an Application log the service cannot read is SQL Server's gap, retried every minute, and never stops Windows logons. **Attacks** reads them live and from the store, with `SQL` in its type column; **Protection** earns its **SQL Server logins** chip, which said "planned"; the command center's attack tile, now **Logon attacks**, says whether SQL Server's were recorded for the hour; `wpshield attacks` gives their coverage a line of its own and `sqlServerCoverage` in JSON; and the MCP tools and the analyst count them as failed logons.

- **A web block list with a switch** (ADR 0014, amendment 8). `wpshield proposals --web` lists the addresses that sent at least two distinct requests, by site and path, that a rule refusing a request on its own matched (`.env`, `.git`, IIS configuration, credential stores, backup copies, PHPUnit, a script under `uploads` or in an asset folder) in the last seven days. `--commands powershell` prints the one line that creates or refills a single rule of yours, `WPShield web`, limited to TCP 80 and 443 so it can never cut Remote Desktop, SMB or SQL Server, and the commands that switch it off and on without losing the list. Never an empty list, at most 1,000 addresses, refused for your allow-list, this host and private ranges, and never counted as the block of an address that tries logons. A block lasts about seven days: a blocked address sends no more requests, so a later apply drops it, and two distinct requests list it again. An enabled `WPShield web` with no remote address, `*` or `Any` blocks every site, and the list says so first. Two settings, `proposals.web_days` and `proposals.web_min_requests`. WPShield still never runs a command.

### Fixed

- **A client that does not deliver its body is no longer reported as WordPress failing.** When a body being forwarded arrived
  more slowly than Kestrel's minimum data rate, ended early or broke its chunked framing, YARP reported `RequestBodyClient`
  and the gateway answered it as it answers an unreachable backend: an Error line, "Proxy failure", and a 502
  `backend_unavailable`. A burst of slow login posts became hundreds of those in minutes. The request evidence blamed the
  site, and IIS logged each 502 as the site's own 5xx, which is how the analyst reads a 5xx. The gateway now answers 408
  `request_timeout` for a body that arrived too slowly and 400 `request_body_incomplete` otherwise, with its request ID. It
  logs a Warning that names the client's failure and the bytes it delivered. The 502 is kept for the backend's own failures.
- **The package is checked for the libraries each program was built with, not only for their names** (ADR 0003, amendment 1).
  The gateway and `wpshield.exe` share one copy of each file, and `wpshield publish` checked only that no name appeared twice.
  ModelContextProtocol 2.5.0 (Dependabot #261) brought Microsoft.Extensions 11 to `wpshield.exe` while the gateway kept 10:
  the directory kept the gateway's copies, and `wpshield mcp` could not start from it, with every test passing. The publish now
  compares each program's `deps.json` with the directory and refuses another assembly version, lower or higher, or an older
  patch, naming the files; a newer patch of the same release is accepted.
- **A release will carry the whole product.** The release workflow published only the gateway, the part that must not go in front
  of a site yet, while the quick start asks for `wpshield.exe`. It now builds two archives, each with its `.sha256`: the service
  with the command line, which is the package CI installs on every change, and the desktop. Both are extracted into empty folders
  and started before anything is published, and a run by hand on a branch does the same without publishing. The release text no
  longer lists as missing what has been done since. No release has been cut yet.
- **A folder asked for without its slash stays on https behind WPShield** (ADR 0001, amendment 3). IIS answers `/wp-admin` with
  a redirect to `/wp-admin/` written with the scheme of the connection it was asked on, which behind WPShield is the private
  http one: a visitor who came over https was sent to `http://`, where a site with no http binding answers 404. The gateway
  gives that redirect the visitor's https back, and only that one; every redirect the site writes leaves as it was written.
- **The IIS posture tile is no longer green over a critical finding** (ADR 0013, amendment 4). Its color followed only the share
  of pools without administrator rights. The worst finding of a current, complete reading now decides, the tile says it in words,
  and green needs every check to have run and left no warning. A reading by the service's account, which cannot look at everything,
  no longer hides the last complete one. `wpshield host posture` and the MCP tool `iis_posture`, and so
  the analyst, give the same verdict.
- **The tests against a real IIS run, and say so when they do not** (M1.3). They ended early where no IIS site answered and were
  counted as passed, on CI too, where nine of the eleven never asked IIS anything. They are now skipped with the reason. A test whose
  assertion could not fail is gone.
  They send requests only where `WPSHIELD_IIS_LABORATORY=1` says that 127.0.0.1:8081 and 8082 are a laboratory. Those are
  also the private bindings of real sites behind WPShield, and wherever both answered, the suite used to send requests to
  them. CI makes two loopback sites, sets the variable and runs them there, and a missing site is a failure. A `502` no
  longer passes, and each request has to reach the site its host name names.
- **The posture never names a site.** One audit check, `AUDIT-006`, has the site's name in its ID and title, and both reached the
  stored summary and the MCP answer even with `mcp.host_details` off. Only the check, its severity and a count are stored now,
  and rows stored earlier are cleaned when they are read.
- **The posture history keeps its newest readings.** It returned the oldest 500, about 125 days of them, and then stopped moving.
- **The notice names every package.** `NOTICE.md` called its list complete and left out six packages, SharpPcap and PacketDotNet
  among them, and gave an older version for four. PacketDotNet is under MPL-2.0, which asks whoever distributes a build to say
  where its source is. A test now compares the notice with `Directory.Packages.props`.
- **An IP restriction in IIS keeps working behind WPShield** (ADR 0001, amendment 2). IIS checks the address twice there, and the
  second time it sees 127.0.0.1: a folder open to a few addresses, such as `wp-admin`, was closed to those too, and a limit per
  address counted every visitor as one. `PRE-023` and `PRE-024` report both, with the line that allows 127.0.0.1 in that folder,
  and `setup` and `enable` refuse until it is done. `PRE-025` names rewrite rules that decide by the address. `PRE-017` now looks
  at every site, its applications and the server-wide rules, also with `--site`.
- **`PRE-017` and `PRE-018` work against a real IIS.** IIS gives the action of a rewrite rule as a number, and they compared it with
  the word `Rewrite`, so neither ever named a rule. If you relied on their silence before changing a server-wide ARR setting,
  run `wpshield preflight` again. `enable` was not affected: it always puts its rule first.
- **A visitor could skip WPShield by sending a header** (ADR 0001, amendment 1). The IIS rule let past what carried
  `X-WPShield-Request-ID`, and IIS reads it before the gateway can strip it. The rule now looks at the connection, the
  gateway refuses such a request with a 508, and `PRE-021` names a rule of the old kind: run `wpshield enable --site "<name>"`
  to replace it. A server without a WPShield rule was never affected.
- **`wpshield setup` and `enable` work against a real IIS** (ADR 0005, amendment 1). The server variable was written where IIS
  answers 500. Setup now leaves collect-only mode, trusts IIS on the same server, restarts the service to read the site, and
  accepts its own gateway on port 10000. Enable rehearses before any visitor is sent, checks every public address and that
  the answer came through WPShield, and reverts only what it added.
- **A redirect from a site behind WPShield goes where the site says.** ARR puts the visitor's own address in its place, so one
  from http to https, or from `www` to the plain name, went round in circles. It is a server-wide setting, so `PRE-022` and `enable` say how to turn it off, and nothing changes it for you. The scheme WordPress
  is told is now the one the visitor used, and not always https.
- **Sites behind WPShield come back after an upgrade.** It brought back the example sites of the shipped file, and the gateway
  refuses to start on them beside real ones. They still answer an error while the service is stopped for the copy.
- **An upgrade no longer copies over a process that is still closing.** Windows reports the service as stopped a moment before
  its process ends, and an upgrade in that moment failed on a file in use, with the service stopped and some files replaced.
  It now waits for the process, and copies nothing if it does not end.
- **The day's mail called its web count whole while sites went unread.** It now reads "at least".
- **A site removed from IIS no longer counts as "not read" for ever** in the desktop, `wpshield web` and the analyst's
  answers, and sites without an HTTP binding no longer keep the web coverage at "partial".
- **`list_settings` gave the analyst the site names of `http.proxied_sites`** without `mcp.detailed_records`. It now gives
  their number, like every web answer.
- **The analyst never reads "in the rule" as "blocked"** (ADR 0010, amendment 14). An address that `WPShield web` names is
  blocked only while the rule is on: answers now say `blocked_by_web_rule` beside `in_rule`, and a rule that is off blocks
  nothing.
- **The disclosure before the analyst runs names what a web finding carries.** Without `mcp.detailed_records`, web findings
  still leave one by one, with their time, site number, address and rules; the disclosure said no single records left.
- **An earlier answer cut when it was stored** reaches a follow-up marked incomplete, like a run that reached a limit.
- **A daily review is checked against the readings it made** (ADR 0010, amendment 15). It could say FINE about an area it
  never read. When a planned reading was not made, or every call to it failed, WPShield's own notice now goes above the
  answer in every view, naming the readings and the areas nobody checked. That review counts as partial on the command
  center, `wpshield analyst daily` exits with 2, and an empty answer is stored as failed instead of completed.
- **More than 200 firewall rules no longer stop a block** (ADR 0015, amendment 2). The desktop refused **Block in the
  firewall…** and **Apply now…** once you had 200 rules, because that was all WPShield stored to mark its tables.
  - The number of rules never refuses a block now. Past 5,000, the confirmation says a table may not show it.
  - **The tables, the command line and the analyst mark up to 5,000 rules**, with 20,000 entries. **Update the service too:**
    it takes the reading they use.
  - One rule with more than 2,000 entries was cut in the store and still called complete, so an address past that looked
    free. It is kept whole, or the reading says it is partial.
  - A reading that changed nothing is stored once, so thousands of rules do not fill the evidence store.
  - `wpshield host blocks` lists the first 50 rules, those that need reading first, and every one with `--all`.
- **Installing over a service that already exists works.** An install over one registered by hand, as an interactive
  service, stopped at step 4 with error 87 and left it at LocalSystem. Now it takes the WPShield account, starts with
  Windows, and a configuration that is replaced stays beside the new one as `appsettings.Local.json.<UTC time>.bak`.
  `--path .` and a path that ends in `\` put every file where it belongs. They did not.
- **The IIS permissions in the guide work the first time.** They named two files and not the folder that holds them, and
  with those two alone **IIS never answers the service**. The site list is read on the loop that records the logons, so
  that could stop all collection, with nothing in the log. The block is complete now and covers every site, the service
  names the permission that is missing, and it waits for IIS 30 seconds at most.
- **`wpshield status`** reads a service path that has no quotes, instead of reporting an installation at `C:\`. It also says
  when the service does not start with Windows, and no longer calls a log directory restricted when nobody looked at it.
- The package is installed for real in CI, on Windows Server 2022 and 2025, over an existing service and as new.
- **A noisy scan no longer hides the file that answered it** (ADR 0011). The IIS log sensor kept 200 findings per
  address, site and hour and only counted the rest, so a scanner could spend them on `.env` requests and the stray
  PHP file that answered next (`WEB-OBS-001`) was a number with no path. Each rule or observation ID now keeps up to
  50 rows of its own. `WEB-OBS-001` is also counted from the complete hourly totals, so the list by ID agrees with
  the summary. Rows already lost stay lost; if that hour's IIS log is still there, it has the paths.
- **`wpshield host blocks` no longer stops with "The range must end after it starts"** right after the
  collector starts. The first reading of your rules spans no time, and the seen-again section read the
  evidence over that empty range. It now says your rules were read once and that seen again starts with
  the next reading, within 15 minutes; `--json` gives `"followed": false`.
- **A site put behind a proxy later no longer lets its proxy into the web block list** (ADR 0014, amendment 10). A
  request keeps the mark it was written with, so a site added to `http.proxied_sites` late still counted its earlier
  requests for the list's whole window, and the proxy's address could be listed, blocking every visitor coming through
  it. A site behind a proxy now never counts, earlier requests included; the tab, `wpshield proposals --web` and the
  analyst say how many sites were left out.

### Known limitations

- **"No failing routes" is not "no failures".** An error that HTTP.sys answers itself, such as some 503s, goes to the HTTPERR
  log, which WPShield does not read yet.
- **A name in a path is kept, and so is a code made only of letters.** `/author/maria` reads like any other route. Routes are kept for 14 days by default.
- **A site with no log reads as "no requests yet".** WPShield cannot tell it from a site that logs somewhere else, for example
  only to Event Tracing for Windows, so it raises no notice for it.
- WPShield reads SQL Server's login auditing as configured, and SQL Server applies a change only when it restarts. The newest reading speaks for every range, so days before you corrected the setting still read as recorded (ADR 0013, amendment 2). A translated instance's reasons all read `other`: they count as failures, never as names that exist or not. Lockouts (18486) and expired logins (18487, 18488) are not read yet. Past the detailed retention, the hourly aggregates no longer say which service an attempt came from.

## [0.3.0] - 2026-12-09

The first version cut. It gathers everything from the bootstrap to this date, including the work that
carried the 0.2.0 number, which was never cut on its own. `wpshield version` names the commit, which is
what tells two builds of 0.3.0 apart.

### Added

- **The analyst knows what you already blocked** (ADR 0014, amendment 6; ADR 0010, amendment 7). `top_sources`, `web_top_sources`, `source_history` and `address_report` say for each address and its network whether your own firewall rules block it: `blocked`, `limited` to some ports, protocols or profiles, `partly`, `not_blocked` or `unknown`, with the reading's time. `not_blocked` needs a complete reading from the last 45 minutes, and a mark from an older reading is reported as one. The rule's name leaves only with `mcp.host_details`, the rules' address lists never leave, and the disclosure you confirm before sending says so.
- **Do your blocks hold?** (ADR 0014, amendment 7). `wpshield host blocks` lists the addresses a rule of yours closes on every protocol, port and profile that still showed up in failed logons or the IIS logs after the rule covered them, with the rule, the cover time (`>=` when it predates the 7 days of readings kept) and lower-bound counts. A gap between readings, a partial reading or a rule that left and came back starts the count again; port-limited rules and proxied web rows are not judged. It says "seen again", never "failed", and quiet is never offered as proof.
- **What you already blocked, wherever an address appears** (ADR 0014, amendment 4). A **Firewall** column in **Attacks**, **Web**, **Networks**, a network's addresses and **Protection** says **Blocked by you**, **Blocked on TCP 3389** or **Partly blocked**, with the rule's name, from the newest `firewall_blocks` snapshot. A row blocked whole on every port is muted, and each footer says how many of your rules block and when they were read. **Pending only**, one choice for the three tabs, sets those rows aside and says how many. In **Networks** it ranks what is left again and turns **%** and **Cum. %** into shares of the networks still listed, so the 80% line marks what to block next. A network partly covered, or covered only on some ports, one protocol or some firewall profiles, stays listed. Without a complete reading from the last 45 minutes nothing is set aside, and the check box says why. Evidence only: nothing reaches the decision engine, and nothing changes the firewall.
- **`firewall.rule_names`** (ADR 0014, amendment 5): names of your own firewall block rules besides group `WPShield` and names that start with `WPShield`, which always count. Each entry matches a rule named so or starting so, without regard to case; up to 20. `wpshield proposals`, the `firewall_blocks` fact (within 15 minutes) and `wpshield host --live` all read it, so they agree about whose a rule is. A name never changes what a rule does: an allow rule is still never a block.
- **`wpshield host blocks`** and a new host fact, `firewall_blocks` (ADR 0014, amendment 3): your own Windows Firewall rules (group `WPShield`, or a name that starts with `WPShield`), read every 15 minutes from the same read-only firewall read as the listening ports. Each rule shows its state, its ports and its addresses and networks as written, and its review date. A rule limited to some ports says so, and an entry WPShield cannot check is counted. A firewall that cannot be read, or more rules than a snapshot keeps, reads as unknown, never as "not blocked". Nothing changes the firewall, and no analyst tool reads it.
- **`wpshield host blocks`** and a new host fact, `firewall_blocks` (ADR 0014, amendment 3): your own Windows Firewall rules (group `WPShield`, or a name that starts with `WPShield`), read every 15 minutes from the same read-only firewall read as the listening ports. Each rule shows its state, its ports and its addresses and networks as written, and its review date. A rule limited to some ports says so, and an entry WPShield cannot check is counted. A firewall that cannot be read, or more rules than a snapshot keeps, reads as unknown, never as "not blocked". Nothing changes the firewall, and no analyst tool lists the rules.
- **Analyze with AI…** on more of the desktop's tables: a network's addresses in **Networks**, and every decision in **Protection**. On a port in **Local ports**, **Analyze exposure with AI…** opens the analyst with **Host health and exposure** chosen. As before, nothing is sent until you press **Send**, and the item is disabled for a row whose target the guide does not accept. One shared menu now serves every table.
- When an analyst run uses all its tool calls, it now gets one last turn without tools, and its answer is kept as a **partial analysis** (ADR 0010, amendment 6). WPShield, not the model, adds a notice wherever the answer is shown or copied. A follow-up also tells the model that an earlier partial or cut-off answer is incomplete. After each round, the model sees how many calls remain. If the last turn gives no answer, the run stops as before.
- **Hide conversations** in the desktop analyst gives the list's space to the chat, and the choice is remembered. While the list is hidden, **New conversation** stays at the top of the chat, and Ctrl+F brings the list back.
- `analyst.max_tool_calls` sets how many tool calls one analyst run may make: 12 by default, from 5 to 30 (ADR 0010, amendment 5). The model is told the same limit, and a stopped run names the setting. `wpshield analyst status` shows it, and the desktop shows every call of a saved run even after the limit is lowered.
- A social preview card for the repository and the landing page (`assets/social-preview.png`, 1280 × 640): the research-preview badge, the WPShield wordmark and message, and the AI analyst window, rendered from `tools/social-preview/social-preview.html`. It replaces an early SVG card that described only the upload rules.
- The AI analyst looks like the rest of the desktop: the short answer is a card with a teal rule, tables have banded rows, hairline rules and columns sized to their content, a line that may loosen protection is amber with its marker, the loosening notice is a callout, guided analyses are pills, **Send** is the primary button, and the day's runs show as a bar. Tool chips show times as the desktop does (`2026-11-23 12:42 UTC`). In the console the short answer is a rounded panel, headings are rules and tables have rounded borders. The screenshot tool renders the analyst too, in English and Spanish, from a scripted conversation over the synthetic store, and the README and the landing page show it.
- The optional analyst supports Ollama with its native chat API and read-only tools. It needs no
  key, defaults to loopback, and requires HTTPS for a remote host. `wpshield analyst test` checks
  reachability, the installed model and tool support without a chat. The Ollama context guard and
  run timeout are configurable. Reports record estimated and measured context per chat and Ollama
  usage is excluded from the paid token budget.

- The optional analyst supports OpenAI through the Responses API with `store: false`. Select
  an OpenAI model explicitly and use `wpshield analyst key set openai` or `OPENAI_API_KEY`.
  OpenAI uses the same read-only tools, budgets and reports.

- The analyst now requests a short answer, findings, manual checks and coverage in that order. The
  desktop and interactive console share a closed format with tables and visible loosening warnings.
  The desktop collapses coverage; `--plain` and redirected output retain the previous text format.
- The desktop **AI analyst** opens a conversation list and chat. Each turn requires an explicit
  send and uses the existing UTC budgets. Consent is per conversation and disclosure, and the exact
  follow-up message can be reviewed before sending. The transcript shows live read-only tool
  calls, then the labelled plain-text answer or the reason the turn stopped.
- `wpshield version` names the commit the build came from (`WPShield 0.2.0 (commit 9f82520) - research preview, not approved for production traffic`), since every package of a release line carries the same version number. `unknown` when the build carries no commit.
- **Analyst key** in desktop Settings saves or removes a masked key in Windows Credential Manager
  for the displayed Windows account, independently of the evidence store and without elevation.
  The section shows which source takes precedence and can test the saved provider configuration.
- Continue saved analyst conversations with `wpshield analyst ask --continue <id> "<question>"`
  and list them with `wpshield analyst conversations`. Schema-1 reports remain readable and migrate
  to individual conversations. Follow-ups carry bounded question and answer text, and guided
  previews now show the opening message for their selected role.
- Desktop grids share a style with visible multi-column sorting, row counts, typed columns and
  share bars. Quick filters search cleaned text in visible columns; copying rows uses the CSV
  formula guard. Column widths, visibility and sort are saved per viewer, outside the evidence store.
- **Settings** uses catalog-defined toggles, bounded numbers, explained choices, validated text and
  list editors in English and Spanish. IIS site suggestions come from the last recorded snapshot,
  with manual input still available. Inline corrections include examples; a preview shows the old
  and new values and when they apply. **Advanced (JSON)** and audited, administrator-only writes
  remain available, and CLI validation messages are unchanged.
- The analyst's provider key can be saved in the user's **Windows Credential Manager** (ADR 0010, amendment 1):
  `wpshield analyst key set <provider>` asks for it at a prompt that shows a star per character and stores it as
  `WPShield/analyst/<provider>`, encrypted by Windows; `key remove` deletes it. The environment variable is still read first,
  `status` names which source the key came from and never what it holds, and a saved key is scrubbed from provider
  messages like an environment key. The key is never a setting, an argument or anything a tool returns.
- **AI analyst** in the desktop shares the CLI's read-only tools, provider checks, UTC budgets and
  saved reports. Seven bilingual guided analyses preview the message and require consent before
  the first run in each window. **Analyze with AI…** opens a source investigation from Attacks,
  Networks or Web without sending anything. Reports are read-only plain text and highlight
  recommendations that would loosen protection.
- `wpshield proposals` also proposes **returners** (ADR 0014, amendment 1): a target the engine decided against that had
  failed logons on `proposals.return_days` (2) distinct days within the lookback is proposed whether it is active now or
  not. The days come from the stored hourly attempts, which reach back further than the engine's decisions; on the first
  real host every attacker had decisions on one day only, so the 7-day observation proposed nothing. Every row now shows
  its days with attempts beside its days with decisions.
- The WPShield Windows service continuously collects failed logons, IIS W3C evidence and host
  facts. `Evidence:CollectorOnly` starts the service on loopback with zero traffic routes. The
  installer prints optional IIS read grants by SID, and access failures show coverage gaps or
  unavailable snapshots with remedies.
- The desktop **Networks** tab adds **Web** and **Both** alongside **Logons**. Web ranks IIS attack
  signals and counts protected addresses separately. Both ranks networks seen in the two channels
  by the sum of their two shares. The sortable **Channel** column identifies gaps in the other
  channel, and the address detail shows both measures.
- `wpshield proposals` (ADR 0014): what WPShield proposes you block, built over the engine's would-block decisions with a
  persistence window - `candidate`, `proposed`, `quiet`, `blocked` by one of your rules (group or name prefix `WPShield`),
  or `refused` because it could lock you out. `--commands powershell|netsh` prints each block with its undo and a review
  date, built from parsed values only; `--export cidr|csv` prints the list for a provider's network firewall. Proposals are
  never decisions and never reach the engine, and WPShield never runs a command: a source scan fails the build if the
  proposal code can start a process or reach the firewall's COM interface. Six `proposals.*` settings join the catalog.
- **Networks** in the desktop **Attacks** window ranks recorded failed logons by IPv4 /24 or IPv6
  /64. Its Pareto chart shows the top 20, the rest together and the 80% reference. The table shows
  exact CIDR labels, decisions in force and the historical share of selected networks. It opens a
  network's sources in the shared detail panel and reports coverage gaps and scan limits.
- `wpshield web --site <id|name> --markdown` exports a read-only, per-site IIS evidence report.
  Coverage comes first, then UTC-hour totals, recorded 2xx responses and fixed review guidance by
  rule or observation. The report omits source addresses and user agents and confines request
  paths and methods to bounded code blocks.
- A source-only tool generates a synthetic evidence store and renders the six desktop views in
  English and Spanish at a fixed size and DPI. The README and landing page use those captures.
- Host facts refined after the first real `wpshield host` run (ADR 0013, as built), all read-only and bounded:
  - `listening_ports` names, for each port open to any address, the enabled allow rules that open it (at most five, a
    program rule on any port marked as such) or why no rule was needed; `wpshield host ports` prints them under each red
    port and, with `--all`, under every port open to any address. In MCP (`opened_by`) they are host details behind
    `mcp.host_details`.
  - `host_health` records how far back the System, Security and Application logs reach, their size, and the event that fills
    the newest 5,000 records; a log shorter than a week is called out with the manual `wevtutil` remedy. An unreadable log is
    unknown, never empty. In MCP (`event_logs`) the dominant provider is a host detail.
  - When the Windows Update log names no cumulative update, the patch level adds the newest installed hotfix from
    `Win32_QuickFixEngineering`, labelled with that source; an unreadable list is unknown. A kernel file revision a little
    below the `UBR` is stated as normal, because not every update replaces `ntoskrnl.exe`.
  - The services inventory flags `not-running` (automatic, but start-pending, paused, or stopped after a failure in 24 hours),
    `start-pending` and `flapping` (ten or more state changes in an hour), from at most 5,000 System records.
  - `wpshield host inventory tasks` folds the Microsoft-signed tasks under `\Microsoft\Windows\` that are listed only for
    running a script host into one counted line; `--all` shows them. They are still read and stored.
- **Export CSV…** on every desktop table (right-click): **Attacks**, **Web**, **Protection**, **Local ports**,
  **Port traffic**, the **Settings** history and the **Audit references** list. It writes exactly what the table shows
  (visible columns, rows in their current sort, headers in the window's language) to the one file chosen in a save
  dialog that starts in Documents. The file is UTF-8 with a BOM, RFC 4180 quoted, with CRLF line ends. Numbers and UTC
  times are written as values. Every text cell is cleaned like the window cleans it and bounded, and gets a leading `'`
  when it would start a spreadsheet formula (`=`, `+`, `-`, `@`, tab, carriage return or their full-width forms). The
  rule follows the column's type, never the value, because paths, attempted account names and labels are
  attacker-chosen.
- Six read-only host tools in `wpshield mcp`, which the AI analyst gets too (ADR 0013 as built, ADR 0008 table):
  `host_health` (uptime, CPU, memory, disk, the patch level as Windows reports it, the unexpected restarts of the last 30 days
  with their bugcheck codes, and the last 24 hours), `iis_sites`, `iis_posture` (the audit's summary and the history of pools
  running as an administrator), `listening_ports` (verdicts by the Windows Firewall rules, red marked), `rdp_sessions` (`24h` or
  `7d`) and `host_inventory` (a required `kind`: `accounts`, `services` or `tasks`, with flags and the changes of 7 days).
  - They answer only from the collector's snapshots through `HostFactsQueries`; none reads the host. Every answer starts with the
    snapshot it read: read time, age, whether it is stale, and its status with the reason and remedy. A remedy, and a reason
    that is not a fixed code, can name a path or a site, so without `mcp.host_details` only the reason code is returned and the
    remedy reads "withheld (mcp.host_details); run `wpshield host` on the server to see it". A fact never read is
    `no-snapshot-yet` with `null` values, and restarts are counted only once the collector has recorded reading the System log
    (`HostFactsQueries.RestartsReadUntil`): unknown is never none.
  - The new gate `mcp.host_details` (default `false`, read when the server starts, separate from `mcp.detailed_records`) decides
    whether the names of sites, pools, accounts, services and tasks, host names, paths, local addresses and RDP source addresses
    leave the host. Without it they read `withheld`; counts, verdicts, port numbers, executable file names, restart times,
    bugcheck codes and the full-name indicator are always returned. With it, every name comes back as untrusted text, because on
    a compromised host the attacker names tasks and services. `list_settings` shows when a change waits for a restart.
  - The analyst is offered 24 optional parameters across 20 tools, exactly the strict-tool-use limits: the host tools add only the
    range of `rdp_sessions`. A test pins both numbers.
- The bilingual desktop **Command center** opens as the home view. It reads recorded collector,
  logon, IIS and host facts every 30 seconds while visible and pauses when minimized. The tiles
  link to detailed views and show coverage, staleness, restart codes, health and posture trends,
  and exposure by the Windows Firewall rules. A zero `WEB-OBS-001` count turns green only with
  full coverage for every site. The Web address table fits at the default width and keeps full
  column names in tooltips.

- The bilingual **Web** tab in the desktop's **Attacks** window reads IIS evidence by time range
  and site through `WebEvidenceQueries`. It shows site coverage, remedies and time gaps before
  totals, a timeline and an address table. A red `WEB-OBS-001` card flags 2xx PHP responses outside
  WordPress entry points. Address details show cleaned paths and reuse the audited **Label…** and
  **Allow…** actions. Web evidence produces no decisions or blocks.
- Four read-only tools in `wpshield mcp`, which the AI analyst gets too (ADR 0008 table, ADR 0011 as built):
  - `web_summary`: the IIS log evidence of a range, coverage first (every site the sensor knows, read or not and why), then requests, findings and the observations `WEB-OBS-001` to `-003`, per rule and observation;
  - `web_top_sources`: the addresses the web evidence kept, most flagged first;
  - `web_findings`: the newest findings, for one site or one address if asked;
  - `address_report`: one address across failed logons, decisions (with the one in force now), web evidence, its label and whether the allow-list or a private range keeps the engine from deciding against it.
  The web tools take the ranges `wpshield web` takes (`1h` to `30d`) and a site by its ID. Site names, request paths, user agents and site remedies leave the host only with `mcp.detailed_records`, wrapped as untrusted; without it an answer carries site IDs, counts and rule and observation IDs. Web evidence stays evidence only: nothing is decided or blocked from it.
- Host facts (ADR 0013), **read-only**: nothing on the server is changed, and every remedy is text.
  - `wpshield evidence collect` takes bounded snapshots of the host on fixed cadences and stores them in the evidence store:
    health every 5 minutes (uptime, CPU, memory, free space per volume, store size, and the patch level: `CurrentBuild`, `UBR`
    and `DisplayVersion` from the registry, the `ntoskrnl.exe` version, the newest successful cumulative update from the Windows
    Update log with its date, and failed installs in 30 days - facts only, never an "outdated" verdict, and `unknown` when the
    log is unreadable); unexpected restarts at start and every 15
    minutes, from System log events 41, 6008 and 1001, each crash recorded once with its bugcheck code and kept even if the log is
    cleared (`host.unexpected-restart`); IIS sites, listening ports and RDP sessions every 15 minutes; the audit's posture and the
    inventory of non-Microsoft accounts, services and tasks at start and every 6 hours. Reads run in the background, one at a time,
    each within a time budget; failed-logon collection never waits for them, and nothing they read reaches the decision engine.
  - Listening ports get an exposure verdict **by the Windows Firewall rules** (`open-to-any`, `restricted`, `blocked`,
    `local-only`, `unknown`), never "reachable". SMB, RPC, SQL Server, MySQL, PostgreSQL, VNC and WinRM open to any address are red.
  - The inventory never stores arguments: they become flags (`has-arguments`, `encoded-command`, `contains-url`,
    `user-writable-path`). Microsoft-signed items are left out unless they run a script host or carry one of those flags.
    Authenticode (embedded and catalog) is checked without revocation, cached, at most 300 per snapshot. Changes between
    snapshots are recorded as `host.inventory-change`, at most 500 a day per kind, the overflow counted.
  - The full-name indicator: attempted account names (the detailed attempts still kept, 14 days by default, 30 at most) are
    compared in memory with the local accounts' full names, ignoring case, accents and spacing, and only whether any matched,
    and how many, is stored. The full names are never stored, logged or shown.
  - ADR 0013 records what was built differently in an "As built" section (en/es).
  - RDP sessions take their source address from LocalSessionManager 21 and 25, never from the client-reported address.
  - `wpshield host [health|sites|posture|ports|sessions|inventory <kind>] [--live] [--json]` shows them, each with its age and
    status; a stale snapshot is marked, a fact never read says so, and `--live` reads now and writes nothing.
  - `wpshield audit` records its summary (finding IDs, severities and counts, never names) as a posture snapshot in WPShield's own
    store, and says so in its last line. An incomplete run is never recorded.
  - The new audited setting `mcp.host_details` (off by default) will decide whether the MCP tools of the next phase may return
    the host's names; it changes nothing yet.
  - The read API `HostFactsQueries`, for the desktop command center and the MCP tools that come next.
  - The evidence store's schema 3 adds `host_snapshots` and `host_health_hourly`. The migration is additive: a schema-2 store keeps
    every row, which a test checks against the schema-2 tables written out literally. Like schema 2, it is one-way: update the CLI
    and the desktop together.
- `wpshield audit` reports web roots that share a path with an FTP root or virtual directory, or
  where either folder contains the other (`AUDIT-007`). The remedy is to separate the folders or
  verify FTP user isolation by hand.
- Web evidence from the IIS logs (ADR 0011, **accepted**, with amendment 1). **It is evidence only: nothing is decided from it and nothing is blocked.**
  - `wpshield evidence collect` reads each site's W3C log as IIS writes it. Sites and log folders come from the IIS configuration, read-only, at start and every 15 minutes. At start it reads the last 15 minutes of each log as history, then it follows the files.
  - Every logged request runs the gateway's own request-path rules, from one catalog the gateway now registers too (`RequestPathRuleCatalog`).
  - It also runs three observations, which have no score and are never rules:
    - `WEB-OBS-001`: a 2xx answer to a `.php` file that is not a WordPress entry point, stored per request;
    - `WEB-OBS-002`: a POST to `wp-login.php`, counted per address and hour;
    - `WEB-OBS-003`: a POST to `xmlrpc.php`, counted per address and hour.
  - The URI query, the referer and the user name are never read: their columns are skipped by position before any string exists. A test searches the database files, the log output and every reader answer for markers placed there.
  - Only the normalized path and a cleaned user agent are stored.
  - Requests are counted per site and hour. An address is kept per hour only when flagged or after more than 50 client errors.
  - Each site's coverage is recorded with a reason and a remedy: `access-denied` prints the manual `icacls` grant for `NT SERVICE\WPShield`, and there are reasons for a missing W3C field, central logging, an FTP-only site and a folder no site owns.
  - Addresses of this host, the allow-list, loopback, link-local, private ranges and sites in the new audited setting `http.proxied_sites` are recorded but never counted against.
- `wpshield web [--range 1h|6h|24h|7d|30d] [--site <id|name>] [--source <ip>] [--store PATH] [--json]`, read-only. It shows coverage per site first, then the totals over whole hours, the rules and observations, the addresses kept and the newest findings, with paths labelled as untrusted text.
- The read API `WebEvidenceQueries`, for the desktop's Web tab and the MCP tools that come next.
- The evidence store's schema 2 adds the `web_*` tables. The migration is additive: a schema-1 store keeps every row it holds, which a test checks against the schema-1 tables written out literally. A reader of this build opens a store once a writer of this build has migrated it.
- The new project `WPShield.WebEvidence` is portable and tested on the Linux leg.

- The desktop monitor's **Protection** window, first in its navigation (`--protection` opens it and its elevated relaunch lands there), shows what WPShield is recording and deciding on the host, read-only, refreshed off the interface thread every 15 seconds. The collector's state comes from the store: **Recording** by the same definition that decides what is in force, **Running, not recording** when a collector is alive but cannot read the Security log, **Stopped - last recorded** with the time, or **Could not read the store** with the remedy. Beside it, the Windows service `WPShield` as the service controller reports it, worded so it never contradicts the store (a recording store with the service stopped or absent is `wpshield evidence collect` in the foreground); the mode from `defense.mode`, **Monitor - nothing is blocked**, with Block drawn dotted and disabled; and sensor chips whose dot is earned: Windows logons green when recorded within two minutes, amber when blind or its coverage reports a problem, with the remedy in the tooltip, grey otherwise; SQL Server logins and requests to the sites marked **planned**. The decisions block counts would-block in force and protected, refused and report records of the last 24 hours exactly, lists them in **In force**, **Last 24 h** and **30 days** tabs with search over target, label and rule, and links to Attacks and to Settings on `defense.allow`. Nobody could look, or a period nobody recorded, is `—`, never 0. `EvidenceQueries.DecisionCounts` counts a range's records per action, because a list read stops at its bound.
- A source's detail in the desktop's **Attacks** view can **Label…** the address (its own entry in `labels.addresses`) or **Allow…** it (the exact address, never its network, appended to `defense.allow`), through the Settings window's door: elevated only, one change per open, checked against the value read when the editor opened, validated by the catalog and recorded with the Windows user and a reason. Allow's confirmation says the decision engine will never decide against the address, and that no decision is made about its /24 or /64 either; a warning gives the counts when the address tried nonexistent accounts in the range shown or has a would-block decision in force. A value changed elsewhere meanwhile is not overwritten: the panel says who changed it, reads it again and keeps the text. Without elevation or a readable store both are disabled and say why.
- `wpshield analyst`, an optional AI analyst over the evidence store (ADR 0010, accepted; phase 1), **off by default, and advisory only: it reads and recommends, and never blocks, unblocks or changes a setting.** `status` shows the settings, whether the key is present (yes or no, never the key), today's usage against the budgets and what leaves the host for the chosen provider; `test` checks the provider without a model call where it can (the Relay's `/v1/auth/whoami`, which names the token's project); `digest [--since 24h]`, `investigate <address or network>` and `ask "<question>"` run one analysis; `reports [--last N]` and `show <id>` print stored ones. Providers: the Anthropic API through the official `Anthropic` .NET SDK 13.7.0 (Apache-2.0), default model `claude-opus-5-5`, adaptive thinking, explicit effort (`medium`), `strict` tools with `tool_choice: auto`, and server-side fallback on a refusal; the PeopleWorks Relay's `/v1/messages` lane through the same SDK at `analyst.relay_url` (https only), with no fallback and its cost counted as zero; and a simulated provider (`--simulated`) that sends nothing. Its tools are the MCP server's ten tool functions called in-process, so the `{"untrusted": ...}` wrapping and the `mcp.detailed_records` gate are the server's own; the explicit `from`/`to` range is offered on four of them, because strict tool schemas allow 24 optional parameters in all. Keys come only from `ANTHROPIC_API_KEY` or `RELAY_API_KEY` in the running account's environment, and provider messages, model text and tool arguments are scrubbed of them. Each run is bounded at 12 tool calls, 16,000 output tokens per turn and 5 minutes, and Ctrl+C cancels it; `analyst.daily_runs` (10) and `analyst.daily_input_tokens` (2,000,000) are counted per UTC day and checked before anything is sent, and a bound refuses or stops a run by name, never shortens it. Nothing event-driven starts a run. Reports go to `wpshield-analyst.db` beside the evidence store (never creating the folder), with the provider, the model asked and the model that answered, the role, the question, the tokens, the stop reason, every tool call and the cleaned text (64 KB at most), for 90 days and 1,000 reports. A printed report starts with "AI analysis: opinion, not evidence" ("Análisis de IA: opinión, no evidencia" in Spanish), marks every line that would loosen protection - also when the model did not - and shows a refusal as a refusal with its category. Setting an `analyst.*` key while the analyst is on prints what will leave the host. The gateway references neither the analyst nor the SDK, and a test asserts it.
- New settings, validated and audited: `analyst.enabled`, `analyst.provider` (empty until chosen), `analyst.model`, `analyst.effort`, `analyst.language`, `analyst.relay_url` (no default host; no user name, query or `/v1`), `analyst.daily_runs` and `analyst.daily_input_tokens`, read at each run. None can hold a key.
- A decision engine (ADR 0009, proposed) inside the evidence collector, **in Monitor only: nothing is enforced anywhere.** It turns live, paired failed logons into records in the store's `decisions` table: `HOST-AUTH-001` (one address, 10 failures in 10 minutes, 60 minutes), `-002` (one address, 4 nonexistent account names in 10 minutes, 6 hours), `-003` (8 addresses of one /24 or /64 in 10 minutes, the network for 60 minutes) and `-004` (one existing account from 10 addresses, report only). A repeat within 7 days of a decision's end doubles its duration, up to 7 days. Actions are `would-block`, `protected`, `report`, `expire` and `refused`, mode `monitor`, and reasons give the counts. It never decides against the allow-list, the host's own addresses, loopback, link-local or unspecified addresses, private ranges (unless `defense.include_private`) or an address holding a Remote Desktop session. The RDP port comes from `RDP-Tcp\PortNumber` and is never assumed, and an unreadable connection table refuses the decision. It sees no catch-up record, not even those that pass through the pairing buffer, and reads nothing back from the store. Its state is in memory, bounded (100,000 entries and 1,000,000 items per map, least recently seen evicted, at most 10,000 decisions in force) and ends with the process; a stop ends every decision on the record. No account name reaches a target or a reason.
- New settings, validated and audited like the others: `defense.mode` (only `monitor`, next start), `defense.allow` (canonical addresses and networks, none wider than /16 or /48), `defense.include_private`, and each rule's count, window and duration (`defense.failures.*`, `defense.unknown_accounts.*`, `defense.network.*`, `defense.shared_account.*`), read at each evaluation.
- `wpshield decisions [--range 1h|6h|24h|7d|30d] [--active] [--target IP] [--store PATH] [--json]`, read-only like `attacks`. It lists a range's decisions with counts per action and the coverage they were made under (`no data` where nothing was recorded), or with `--active` what is in force now: made since the engine last started, unexpired, while the collector is recording. Every answer says Monitor: nothing is blocked.
- The desktop's **Attacks** view marks each source with the decision in force about it or its network (**would block**, **protected**) in every range, checked against its expiry when it is drawn: `—` when the store could not be read, empty when nothing is in force, with the footer saying which and when the decisions were read. A source's detail lists its decisions.
- The MCP `decisions` tool returns an engine decision's evidence channel (`security-4625`, `rdpcorets-140`) as a code: it names nobody, so `mcp.detailed_records` does not withhold it.
- The desktop monitor has the WPShield icon (the sidebar's badge: a dark shield with a check on mint) on the executable, every window's title bar and the taskbar, in 16 to 256 px. A window added later gets it without its own markup.
- The desktop monitor's **Settings** window reads and changes the evidence store's settings without a JSON file (`--settings` opens it). It lists every `SettingCatalog` key with its value, whether it is the default, who changed it last and when, when it takes effect and its history, and picks the editor from the shape of the catalog default: a check box, a number or text box, an address-or-network-to-label table, a list of entries, or JSON for any other shape, and **Edit as JSON** switches any editor to JSON and back, so a key added to the catalog later is editable with no desktop change. The catalog's own validation decides and its words appear under the editor; **Save** needs a valid changed value and a reason, **Reset to default** needs a reason, and both are recorded with the Windows user as `wpshield settings` records them. Saving applies nothing and says when the change takes effect. Without elevation the window is read-only and offers to reopen elevated; a store it cannot open shows every value as unknown, never as its default; a missing evidence folder or store names `wpshield install` and nothing is created. Each change opens the store for writing only for that change, a value changed elsewhere since it was read is not overwritten, and a failed save says why and keeps the edit. **My current connection** adds the address this server sees for the operator's own Remote Desktop session: an established connection to the configured Remote Desktop port, chosen by this session's newest LocalSessionManager logon or reconnection record (events 21 and 25) when several people are connected, or the only connection when there is one. Several connections with no matching record, a record whose address is not connected now (an RD Gateway) or that says `LOCAL`, a console session or an unreadable connection table offer nothing and say why, listing the connections. The address the client reports about itself (`WTSClientAddress`) is never offered; Microsoft documents it as client-reported, a private address behind NAT.
- The WPShield service records failed Windows logons (Security 4625 and Remote Desktop's RdpCoreTS 140) into the evidence store, continuously: on start it catches up from the logs since the last stored Security record (at most the raw retention), so 4625s a denied Security log withheld are read once access is granted, then follows them live, writes every two seconds, extends its coverage every minute and prunes hourly with the current retention setting. A period is `collected` only while the Security log is actually read; otherwise it is `unavailable` with the reason, and a read bound, a log that starts later, a missing Remote Desktop channel or a full buffer is recorded as such. A failure is logged and retried with a back-off and never stops the gateway; a missing evidence directory is reported once and never created. It records history only. Configured by the new `Evidence` section (`Enabled`, on in the shipped `appsettings.json`; `Path`).
- `wpshield evidence collect [--store <file>]` runs the same collector in the foreground until Ctrl+C, for validating a host without the service. It requires elevation and refuses while the `WPShield` service is running.
- `wpshield install` creates `%ProgramData%\WPShield\evidence` with replaced permissions (SYSTEM and Administrators full control, the service modify, by SID) and prints the Event Log Readers command; `wpshield uninstall` keeps the evidence store and says so.
- Preflight `PRE-020`: whether `NT SERVICE\WPShield` is in Event Log Readers (`S-1-5-32-573`), read by SID. A blocker with the by-SID `Add-LocalGroupMember` command once the service exists, and a blocker when membership cannot be read; information before the install. It never adds the account.
- `wpshield attacks [--range 1h|6h|24h|7d|30d] [--top N] [--source IP] [--json]` reads failed logons from the evidence store, read-only: totals, top sources with network, neighbours, first/last attempt and label, or one address's history. Every answer says whether it comes from detailed records or hourly aggregates, and lists the time the service did not record as "no data", never zero. A store that is missing, cannot be opened without elevation, or has another schema is an error with its reason (exit 3, 1 or 2), never an empty table. Ranges from a day up start on a whole hour or UTC day, so hourly totals add up exactly.
- `wpshield settings list | get | set | reset | history` reads and changes the evidence store's settings. Reads fail rather than print defaults when the store cannot be opened; `set` and `reset` need elevation and `--reason`, refuse unknown keys with the known ones, never create the store, record the Windows user and the reason, and say when the change takes effect (next use or next start) instead of implying a reload. A text setting takes a bare word and `--value-file` takes an object, because Windows PowerShell 5.1 drops the quotes inside an argument.
- The desktop's **Attacks** view gains **7 d** and **30 d**, read from the evidence store (hourly and daily timelines, top sources, a source's history with when WPShield first saw it). Without a readable store the two chips are disabled and their tooltip says why; 1 h, 6 h and 24 h still read the Security log and stay live. From hourly aggregates the detail says account names and single attempts are no longer kept. The view opens on the `attacks.default_range` setting.
- Labels from the `labels.addresses` setting appear next to matching addresses and networks in the desktop and the CLI (`AddressLabels`: exact address first, then the longest prefix). A label describes an address; it never allows or blocks one.
- `wpshield mcp`, a read-only Model Context Protocol server over the evidence store (ADR 0008, proposed), for Claude Desktop, Claude Code or another MCP client to start on stdio: `attacks_summary`, `top_sources`, `source_history`, `attack_timeline`, `coverage`, `decisions`, `evidence_kinds`, `evidence_events`, `list_settings` and `address_labels`. It opens no port and no tool blocks, unblocks or changes a setting. Attacker-chosen text (account names, event subjects and details, reasons, labels) is cleaned again and returned as `{"untrusted": ...}`, and every tool description says it is data, never instructions. Answers are aggregated unless the store setting `mcp.detailed_records` is true (read at start); every answer states its coverage and gaps, and a store that cannot be opened is an error naming why (`missing`, `needs-elevation`, `schema-mismatch`, `unreadable`), never an empty answer. Uses the official C# SDK, `ModelContextProtocol` 2.4.0 (Apache-2.0).

- `WPShield.Evidence`, the local SQLite evidence store of ADR 0007 (accepted, with an amendment for settings and events): failed logons (detailed and hourly), block decisions, coverage intervals so gaps read as "no data", a generic `events` table for new kinds of evidence, and catalog-validated `settings` with an audited `settings_history`. Bounded by age, rows and file size (retention is itself a setting); fixed parameterised queries for every reader; no entry point accepts a stream or raw bytes. `AuthFailure` and the 4625/140 pairing rule moved here so the desktop and the store count attempts the same way. Tested on Linux as well.

- The desktop monitor's **Attacks** view shows failed Windows logons (Security 4625, any logon type, and Remote Desktop's RdpCoreTS 140) for the last 24 hours and then live: totals, a timeline split into nonexistent accounts and the rest, one row per source address with its network neighbours, search, and a slide-in detail per source. It needs administrator rights and offers to reopen elevated; without them it shows `—`, never zero, and intervals the log no longer covers are drawn as "no data".
- `AuthFailureFeed` in the Security Monitor reads recent failed logons newest first, bounded by records and time, reports how far back each log reaches, and follows new ones through an `EventLogWatcher` subscription. It pairs nothing and decides nothing; the view pairs a 4625 and a 140 of the same attempt so it is counted once.

- The desktop monitor names the process behind each listener (`sqlservr · 4120`) and finds rows by process name. A process that exits between the socket read and the name read keeps its PID and says so instead of guessing.
- The desktop monitor documents how to run a self-contained copy on a server that has no .NET SDK.

- The bilingual desktop **Port traffic** view plots the host sensor's observed inbound and outbound IP bytes per second for selected TCP/UDP ports, including gaps and intervals with unknown coverage.

- The bilingual desktop monitor can open saved RDP, SQL Server and IIS audit snapshots, show each source's reported coverage and copy the selected reference as JSON.

- The desktop monitor charts received and sent bytes per second for a selected Windows adapter, with a pause control and explicit measurement gaps.

- An English and Spanish Windows desktop monitor displays the local TCP and UDP inventory with search, observed owner PIDs and optional five-second refresh.

- `network-monitor --listeners` can filter by protocol and exact local IP address, including IPv6 scope. Within a port and address family, rows sort by numeric address.
- `network-monitor --listeners --port-hints` shows versioned offline registry names for observed TCP and UDP ports.

- `audit-reference` extracts one Windows event or IIS W3C line reference from a saved JSON snapshot by source and record ID or physical line.

- `network-monitor --listeners --owners` adds a timestamped local owner PID for TCP and UDP on IPv4 and IPv6, with reasons for unresolved endpoints.

- `network-monitor --listeners` lists local TCP listeners and bound UDP endpoints with an optional port filter, per-protocol read status and JSON output.

- Flow snapshots report capture state and selected ports. RDP and SQL audit results show their UTC query window and distinguish denied access from other query failures.

- `network-monitor --list-interfaces [--json]` lists local Npcap device IDs, Windows names and IP
  families. Flow capture rechecks the chosen source at startup.

- `network-monitor --flows --history` reports recent received and sent IP bytes per second.
  Intervals carry UTC boundaries, observed counts and gap reasons.

- `wpshield iis-login` reads a copied W3C log for one site and reports traceable authentication
  observations, including challenges followed by authenticated requests and corroborated rejections.

- `wpshield network-monitor --sql-instance` reads recent login outcomes for one SQL Server
  instance from the local Windows Application log, standalone or alongside host flows.

- The host flow monitor accepts `--rdp-port` to show matching remote interactive logon outcomes
  and Security record IDs from the local Windows audit log, including explicit unknown outcomes.

- `wpshield network-monitor --flows` displays local and remote TCP/UDP endpoints, observed IP
  bytes per direction, TCP initiator and capture counters on one selected adapter. Flow mode
  supports both console and JSON Lines output. The Windows sensor now uses SharpPcap 6.3.1.

- The local `WPShield.Evidence` meter counts dropped entries, failed write batches and skipped
  inspection stages. PDF reports identify observed gaps. The offline preview accepts
  `--format community` to export the selected site's aggregate results under a fixed synthetic label.

- **`wpshield preview` compares historical inspection decisions with candidate Monitor/Block
  thresholds offline.** It uses the same score-to-action policy as both serving engines, reads a
  bounded JSONL input for one site, and reports aggregate changes, source versions, coverage and
  exclusion reasons. Missing evidence produces unknown impact rather than zero. It writes no files,
  loads no live configuration and never applies a policy. English and Spanish guides document
  bounds, log completeness limits, privacy and exit codes. It cannot replay changed content rules.

### Changed

- **Settings are grouped, in order and searchable.** The desktop listed its settings by key and showed a title for only seven of
  them, so the list looked unsorted. Every setting now has a title in both languages, sits under a heading for what it is
  about, and is in alphabetical order inside it. A search box (**Ctrl+F**) matches the title, the key, the description, the
  heading and the value shown, ignoring capitals and accents, and never discards an unsaved change. `wpshield settings` is
  unchanged.
- **A connection to Remote Desktop is no longer enough to protect an address** (ADR 0009, amendment 2; ADR 0014, amendment 2). The decision engine and `wpshield proposals` now also need a logon or reconnection from that address, recorded by Windows since it started. On a real host, 10 of 34 decisions in 7 days had been stopped by a connection from an address with no recorded logon. When the logons cannot be checked, or an open session matches no connection, every connection still counts as a session, and the reason says why. This widens what the engine may decide against, still in Monitor only: put your own address on the allow-list before any block is enforced.
- Refreshed the README and bilingual landing page to distinguish recorded evidence, Monitor-only
  decisions and proposals in development. Added an English and Spanish first-week operator guide.
- Desktop tables keep the operator's sort, its header arrow, the selected row and the scroll position across a
  refresh. Before, every Live tick replaced the rows and the sort snapped back. This applies to **Attacks**, **Web**,
  **Protection**, **Local ports**, **Port traffic** and the **Settings** history, through one shared helper, and the
  sort is remembered through an empty or "not read" state in between. **Local ports** can now be sorted too.
  Addresses and networks sort as numbers (`203.0.113.7` before `203.0.113.20`, IPv4 before IPv6). The **Web**
  address table opens with the busiest address first: requests, then findings, then address.
- The AI analyst is offered fewer optional tool parameters than an MCP client, so fourteen tools fit the strict-schema budget of 24 (23 used): `limit` only on `top_sources`, no timeline `bucket`, no `site` on the web tools and no address filter on `web_findings`. The tool's own default applies to what is left out, and MCP clients still see every parameter.
- `wpshield audit` leads the `AUDIT-002` remedy with the HTTP 503 risk of changing a password before
  moving every pool that uses it. `AUDIT-004` lists the WordPress sites that should keep PHP and
  checks effective site mappings even after the server-level handler is removed. Sites without
  HTTP or HTTPS bindings appear on a separate line and do not count as running PHP.
- The gateway registers its request-path rules from `RequestPathRuleCatalog`, the list the IIS log sensor evaluates, instead of one registration per rule. The rules, their order and their scores are unchanged; a test proves the gateway's set equals the catalog.
- `WPShield.SecurityMonitor` targets `net10.0` with an assembly-level `SupportedOSPlatform("windows")` instead of `net10.0-windows`, so the gateway can host the evidence collector; the platform analyzer still refuses any unguarded caller.
- The README and bilingual GitHub Pages landing page now organize the gateway, host flow monitor
  and login evidence by operator task. A synthetic example shows the limits of SQL flow attribution.

- Default .NET gateway options now return the same immutable settings used by the request pipeline
  throughout a startup activation. Reading options after an edit preserves the active policy and
  its recorded revision. Site hosts, trusted peers and rate-limit arrays are protected from mutation
  through configuration readers.

- **Gateway evidence now separates inspection recommendations from actual request outcomes.**
  A versioned `request_completed` event correlates findings with build versions, a configuration
  activation identifier, per-stage completeness and forwarding, refusal, cancellation or failure.
  Upload summaries use `Decision` and `ForwardPermitted` instead of claiming a completed forward.
  Completeness covers the configured sample scope; it does not guarantee durable log delivery.
  See the [English](docs/en/request-evidence.md) and [Spanish](docs/es/evidencia-solicitudes.md)
  field references. Reader-1 remains an evaluation plan, with no runtime integration.

- **The rules are two packages now: `WPShield.Rules.Windows` and `WPShield.Rules.WordPress`.** This
  is the first half of [ADR 0004](docs/en/adr/0004-what-wpshield-stands-for.md)'s first exit
  condition. Five of the eleven rules contain nothing about WordPress - `WP-PATH-002`, `IIS-PATH-001`,
  `PHP-CONTENT-001`, `PHP-CONTENT-002`, `FILE-TYPE-001` - and they moved, with the executable-extension
  vocabulary and the file-signature tables they share. `Rules.WordPress` references `Rules.Windows`
  and never the reverse: WordPress on Windows is the specialisation. "Windows" names the attack
  surface, not a platform; the package references nothing Windows-only and the Linux CI leg now
  builds and tests it too.

  **No behaviour changed.** No rule, score, threshold or identifier moved with the files -
  `WP-PATH-002` kept its prefix because renaming a published ID is its own decision. The shared
  extension vocabulary became `public`: it is the one API the split actually created, and hiding it
  behind an `InternalsVisibleTo` between two production assemblies would have hidden that.

  **The tests were split by method, not by file, and the count proves it.** 94 test methods and 382
  cases before; 94 and 382 after (89 + 293), none lost, none duplicated. A test that measures the two
  packages together - aggregate scoring, the ordinary-traffic corpus, the published calibration - stays
  with the WordPress tests, the only layer that sees both. The synthetic byte fixtures live in one
  file linked into both projects rather than copied, because two copies of a fixture drift the first
  time one is corrected. Getting there took two corrections worth recording: the first cut was by
  section, and a search for `AggregateScore` with a word boundary could not see `AggregateScoreAsync`,
  so several aggregate tests landed on the wrong side; the second missed that a `TheoryData` source
  follows its consumer even when it names no rule.

  The Copilot scoped security instructions applied only to `src/WPShield.Rules.WordPress/**`, so the
  moved rules would have silently lost them. They now apply to both packages.

  **The layering is asserted, not documented.** `PackageBoundaryTests` checks the compiled
  `Rules.Windows` assembly: it must never reference `Rules.WordPress`, the engine, the gateway, or any
  host or platform assembly - with a positive control proving the reference list is real, because a
  row of "does not contain" assertions passes just as well against an empty list.

### Fixed

- **A wide table in an analyst answer no longer squeezes its last column to a letter's width** in the desktop. WPF reads the star widths of a flow-document table as shares of 100, not of their sum; the weights summed to less, so the last column got only what was left, and on a real eight-column answer its text broke at every letter. Columns are now measured with the font they are drawn in and laid out as a browser lays out a table: a table that fits keeps its natural width; otherwise every column gets its longest word first, so an address, a time or a number stays whole, and the rest of the width goes to the longest text. They are laid out again whenever the window's width changes. In a window too narrow even for that, a header's longest word breaks in two, never one letter per line, before the data's do.

- In the analyst window, the confirmation that **Send** needs was hidden when **What leaves the host** was collapsed, and nothing said so. The checkbox now stays visible, a line above **Send** says what is missing, and **Review and confirm** opens the section and goes to the checkbox without checking it. Guided questions now use the desktop's language instead of `analyst.language`, and the header names the answer language.
- A key variable that cannot be a key, such as the one invisible character a failed paste leaves, no longer hides a good saved key. It is never sent and counts as not set: the analyst uses the key saved in the Windows Credential Manager, and `status`, `key set`, Settings and the analyst window say the variable is ignored and why. A run is refused only when no key is saved either. The removal hint also says when the variable is set for the whole machine.
- An analyst table aligns each column as its separator row states, or right when every cell is a count, amount or percentage. In Spanish an address such as `203.0.113.21` was right-aligned, because a Spanish number parser reads it as 203,011,321. The conversation list showed only its first line: a fixed row height hid each conversation's date, turns and status.
- The desktop's analyst chat says when the key variable in its own environment is unusable, instead of "No key for relay". It names the variable, the command that removes it, and that the desktop must be closed and reopened: a program keeps the environment it started with, and Refresh does not change it. `AnalystStatus` carries the reason, never the value.
- A Relay refusal says what the Relay said. `wpshield analyst test` read only Anthropic's `error.message` and printed `400 Bad Request: no error message` for anything else; it now also reads a bare `error` string, `message`/`mensaje`, `detail`/`detalle` and `title`, and otherwise shows a cleaned excerpt of the answer, HTML pages reduced to their text. Always scrubbed of the key.
- A provider key in an environment variable that carries an invisible character - a line break or a `^V` left by pasting - is refused with the reason and the command that removes it, in `status`, every run and the desktop's key panel, instead of being sent and earning a `400 Bad Request` with no explanation. Surrounding whitespace is trimmed, as a pasted key is. The value is never shown.
- `wpshield analyst key set <provider> <something>` says that nothing was saved because the key is never typed on the command line, how to paste it at the prompt, and that PowerShell kept the line in its history file. It never echoes what was typed.
- A read of the Security log that fails part-way - the log wrapping under brute force, which Windows reports as a failed
  query - keeps the records it read and is `limited` by that failure, instead of turning the whole read into "the Security
  log could not be read". A query that read nothing is asked once more within the same budget. The Attacks window then says
  how far back it read and keeps following the log, and the collector's log line carries Windows' own words for the failure,
  which the stored code `query-failed` never did.
- A firewall rule scoped to a service counts only for the process that hosts it. Windows' FTP passive rule names `svchost.exe`
  and every port from 1024, so it was listed under Remote Desktop's port and the dynamic RPC ports, which other services in
  other `svchost.exe` processes own. `listening_ports` now reads which running services each process hosts, read-only, and
  keeps the rule when it cannot; a block rule for a service decides a verdict only when the services are known.
- `wpshield network-monitor --owners` (or `--port-hints`) without `--listeners` says what it goes with, instead of the
  capture mode's list of unknown options.
- `listening_ports` names the program behind a listener whose process refuses to be opened, as some service processes do
  even to an elevated collector, from the kernel's own image name, which needs no access to the process. Such a listener
  read `unknown`, so every program and app-container rule on any port was listed beside the port rule that really opens it.
  A name that maps to no drive letter stays `unknown`, never a guessed path.
- With the owning program unknown, a block rule scoped to a program, an app container or a user no longer makes a verdict
  `blocked`: nothing says it applies. Measured on a workstation, two such rules decided `blocked` for every listener whose
  owner could not be read. Allow rules for programs are still taken to apply, the open direction.
- The owner of a listener bound to a link-local IPv6 address (`fe80::...%5`) is found. The owner tables carry the scope ID in
  host byte order, not the network order their documentation states, so those listeners read `not-observed`.
- A task action that names a program without a folder (`xcopy`, `sc.exe`) is judged for `user-writable-path` where Windows
  finds it - the system folder, then `PATH` - instead of in the folder the collector was started from, which marked every
  bare name when that folder was writable by users. A name found nowhere is not judged.
- An exposure verdict no longer lets a per-user firewall rule (`LocalUserOwner`, the kind store apps install) or an
  app-container rule (`LocalAppPackageId`) open a port the kernel owns, such as SMB's 139 and 445: those rules admit their
  own app only. An owner nobody could read still keeps every rule, as before.
- `RateLimiterTests` no longer sleep on the real clock: the limiter takes a `TimeProvider`, and the tests move a manual one,
  so `RefillsOverTime` cannot fail on a busy machine. The limiter's behaviour is unchanged.
- `WEB-OBS-001` no longer fires on a GET or HEAD of WordPress core's three "Silence is golden"
  placeholders (`wp-content/index.php`, `wp-content/plugins/index.php`, `wp-content/themes/index.php`),
  which scanners request to fingerprint WordPress and every healthy install answers with 200. A POST to
  one, an `index.php` inside a plugin or theme, and path-info after a placeholder are still observed
  (ADR 0011, amendment 2).
- The desktop's **Port traffic** window and `wpshield network-monitor --list-interfaces` said "Check Npcap and access permissions" for every failure to list capture adapters, which an operator without Npcap reads as a permissions problem. They now name the cause: Npcap is not installed (and only traffic capture needs it; installing the driver is the operator's decision), the installed Npcap could not be loaded, Npcap refused access, or another failure shown by its exception type name, never by a native message. The window also says under its heading what it measures, and that it shows how much traffic there is, not who is attacking.
- The evidence timeline treats only the failed-logon collector's own coverage as covering failed logons; another source's coverage no longer hides a gap. Pairing a 4625 with its RdpCoreTS 140 compares each record with at most 256 earlier ones, so a flood of failures in one instant cannot make the collector or the desktop quadratic.
- An evidence-store timeline drew its newest bucket as "no data" while the collector was running, and a day with a service restart as "no data" even when the two recorded intervals touched. The newest bucket now allows the same two minutes `CoveredFrom` does, and touching intervals of one source are joined; a real gap is still never bridged.
- The desktop listener inventory checks process start time against each observed PID before displaying or searching by name. It also identifies PIDs skipped at the per-refresh lookup limit.
- The CLI refuses the legacy `network-filter` command before driver access. Its WinDivert sniff handle could not enforce host-wide blocks. Security Monitor findings remain report-only.

- An unexpected failure in a desktop read no longer closes the window; it shows a message and the other views keep working.
- Adapter, capture-device and process names are shown with control and bidirectional-format characters replaced, keeping accented letters.
- Spanish desktop views no longer show English reason codes such as `access-denied` or `not-observed`.
- The desktop sidebar no longer truncates "Referencias de auditoría" or shows a horizontal scrollbar.

- **The triage tool's two false alarms on a real incident night.** `TRIAGE-010` reported Microsoft
  Defender's own maintenance tasks as running from a suspect location, because Defender's platform
  binary lives under `ProgramData`; it is now exempt by exact shape - `MpCmdRun.exe` in a versioned
  `Platform` folder - and nothing else under `ProgramData` is. And `powershell -File ... -SitePath
  'a','b'` failed with "Site path does not exist" and nothing about why, because `-File` hands a
  list over as one comma-joined string; the tool now recognises that shape when every part exists,
  reads it as the list and says so, keeps a real folder whose name contains a comma, and otherwise
  stops with a message that names `-File` and shows the form that works. Both decisions are now
  functions with no side effects, exercised by `Test-WPShieldScripts.ps1` under PowerShell 7 and 5.1.

- **Concurrent multipart capacity now stays reserved through forwarding**, until its bounded
  in-memory buffer is disposed. Previously a slow backend could retain buffers after the inspection
  slots were released. Monitor still forwards uninspected with a warning at capacity; Block returns 429.
- **Rate budgets match normalized path aliases**, including the additional percent-decoding view.
  Request logs also use normalized paths so control characters cannot reach log consumers.

- **`main` built on one machine only.** `WPShield.SecurityMonitor` referenced
  `System.Diagnostics.EventLog` through a `HintPath` into
  `dotnet\packs\Microsoft.AspNetCore.App.Ref\10.0.10`, a targeting pack that exists on the machine
  that wrote it and nowhere else. Every local build passed and every CI build since 2026-10-20 failed
  with `CS1069`, CodeQL included. It is a central `PackageReference` now, and the three new test
  projects' `GlobalUsings.cs` are in the order `dotnet format` enforces.

- **`wpshield enable` could take a live site down and report success. It cannot now.** The gateway
  answers **421 Misdirected Request** for a `Host` it has no site for. Enabling the rewrite rule
  against a gateway that had not been told about the site therefore pointed every visitor at that
  421 - and `SiteProbe` classified a 421 as *the site answered*, because it fell into the
  "not a 5xx, not a redirect" branch. So the verb applied the change, "verified" it, reverted
  nothing, and printed **enabled and verified** over a site that was down.

  That is the defect this project has spent a week finding in other clothes - a tool reporting a
  state it has not achieved - sitting inside the one verb whose entire justification
  ([ADR 0005](docs/en/adr/0005-putting-wpshield-in-the-path.md)) is *"it verifies the result and
  reverts on failure"*. It was found by reading the code, not by hitting it: the operator's first
  real `enable` was stopped by the unrelated `wp-config.php` guard, which is the only reason a
  production site did not go down behind a success message.

  Closed in both places, because either alone would have been enough and neither alone is trustworthy:

  - **A sixth refusal, before anything is written.** `enable` now reads the installed gateway's own
    `Sites[].Hosts[]` and refuses when the site's public host is not among them, naming the hosts the
    gateway *does* know and where its configuration lives. It has to be a configuration check rather
    than a request, because there is no way to ask a running gateway "would you resolve this host"
    without first pointing traffic at it - which is the thing being guarded.
  - **The probe no longer accepts a 421.** It is the gateway's own signature: the request arrived and
    WPShield refused to own it. The status-to-verdict decision is now a pure function with its own
    tests, so what this verb reverts on can be stated rather than reproduced against a live server.

### Fixed

- **`wpshield setup --dry-run` refused to run until the gateway was installed, which is backwards.**
  A preview is most wanted *before* the install, and `setup` would not print one until after it.
  Found by pointing the verb at a real local IIS for the first time. The installer already states the
  principle for its own preview - *"requiring administrator rights to read that makes the preview
  harder to reach than the thing it previews"* - and `setup` violated it. With nothing installed, a
  dry run now assumes the default install path and step 2 reports `not installed` and stops, which is
  the true and useful answer. Only a real run needs somewhere to write, and only a real run refuses
  without it - now pointing at `--dry-run` when it does.

- **`PRE-016` told an operator to edit an ACL by hand that `wpshield install` replaces for them.**
  On the first real-IIS run the blocker fired on a `C:\ProgramData\WPShield\logs` left over from an
  earlier session, stopped `setup` at step 1, and offered only "remove inheritance and grant the
  service account and administrators" - while `install` hardens that exact directory whether it
  exists or not. It stays a blocker, because a world-readable security log is one; the remedy now
  names the verb that performs it, and says the hand fix is only for someone who is not installing.

- **`wpshield status` told an operator to run a script that was deleted.** With nothing installed it
  printed *"run Invoke-WPShieldPreflight.ps1 first"*; ADR 0003 replaced that script with
  `wpshield preflight` and deleted it. It now names the verbs that exist, `preflight` then `setup`.

### Added

- **Nine request-path rules for what a scan asks every site for - WordPress or not.** Before these,
  none of the requests a scan sends at every site on a shared host met a rule. They were chosen against
  a week of real IIS logs, and that decided their shape: a rule built from a scanner catalogue's list
  of paths missed about 84% of the `.env` probes in those logs, so every rule here matches a segment
  in any position. `EXPOSE-PATH-001` dotenv files, `002` version-control folders, `003` credential
  stores and deploy-tool state, `004` backup copies of a named file and `IIS-PATH-002` IIS and ASP.NET
  configuration score 100; so does `PHP-PATH-001`, PHPUnit's `eval-stdin.php` (CVE-2017-9841), still
  asked for every day. `EXPOSE-PATH-005` database dumps, `NET-PATH-001` ASP.NET Core settings and
  `PHP-PATH-002` `phpinfo` pages observe at 30 and never block alone: a dataset may be published on
  purpose, a Blazor WebAssembly client loads its `appsettings.json` on every page, and real
  installations keep a `test.php`. Against the same logs the twelve path rules put about 110,000
  requests at the block threshold, and none of the sites' answers among them was a legitimate page -
  each was a catch-all page, an empty answer to a departed client, or a script the path rules exist
  to refuse. See
  [the exposure family](docs/en/m2-5-request-path-inspection.md#the-exposure-family).

  **The silent cases are asserted as carefully as the firing ones.** `.well-known/acme-challenge/`,
  `.gitignore`, `.github`, `.envrc`, `sitemap.xml.gz`, `photo.bak.jpg`, and a corpus of ordinary .NET
  and Blazor requests score zero. **`/admin` is deliberately not a rule**, with `/login`, `/dashboard`
  and `/signin`: each is a real route on real sites, and a test asserts they score zero so covering
  one later is a decision.

  **Every shipped rule is now asserted to run.** `RuleRegistrationTests` compares the rules the
  gateway resolves with the rules both packages ship, found by reflection, so a forgotten registration
  fails a test rather than shipping a rule that never evaluates. The ordinary-traffic corpus likewise
  runs every path rule, discovered rather than listed.
- **`wpshield audit` - a read-only posture audit of the IIS server itself.** A web shell in one site
  is an incident; four common configurations of a shared IIS host turn it into a compromised server,
  and no scan of the sites reports any of them. The audit does: application pools that run as
  `LocalSystem` or as a member of the local Administrators group (`AUDIT-002`), pools that share
  `NetworkService` or `LocalService` (`AUDIT-003`), PHP mapped for the whole server with the sites
  that run it without WordPress (`AUDIT-004`), site folders that `Everyone`, `Users`,
  `Authenticated Users` or `IIS_IUSRS` can write into (`AUDIT-005`), and a site that answers any host
  name while its folder contains other sites' folders (`AUDIT-006`) - which is how a stopped site's
  files stay on the internet. See [Audit](docs/en/audit.md).

  **It could not look is never a clean report.** Unelevated, or with IIS unreadable, the run is
  marked incomplete, prints so, and exits `1`; an unresolvable pool account or unreadable folder
  permissions are warnings to check by hand, never passes. Groups are found by SID, so it works on a
  Spanish Windows. It never repairs - every remedy is a change made by hand, asserted by a test - and
  it never reads a password: a pool's account name is read, the password beside it is not, and a
  test scans the source for any read of that attribute.

- **`wpshield setup` - the five steps between an unpacked artifact and a first finding, in order.**
  The operator took the artifact to a real server, ran `watch`, and got a blank console. Seeing
  anything required the host to be ready, the service installed, the site configured,
  `wp-config.php` translating the scheme, and IIS actually forwarding - five things, each with its
  own verb or none at all, and nothing that said which one was missing. In his words: *"pense que
  solo ibamos a tener un solo producto que instalaba servicios y monitoreaba"*. The pieces were each
  defensible; the assembly was not.

  ```
  wpshield setup --site "peopleworks.example"
  ```

  Most of the time that is the only flag needed: the hosts and the destination port are read from the
  IIS site's own bindings. It prints one line per step and **stops at the first blocker**, naming what
  to fix:

  ```
    [1/5] preflight            ok
    [2/5] gateway installed    ok    Running, answering on 127.0.0.1:10000
    [3/5] site configuration   done  peopleworks.example -> 127.0.0.1:8081
    [4/5] wp-config.php        STOP  MISSING the X-Forwarded-Proto translation

    Stopped at step 4 of 5. Nothing after it was attempted.
  ```

  **It orchestrates; it does not reimplement.** Each step delegates to the piece that already owns
  that question - the preflight checks, `InstallationReport`, the site table, and `enable` itself, so
  every refusal that verb owns still fires and the revert-on-failure guarantee is the same one. A
  second copy of any of those rules is how `setup` would start calling a site ready that `enable`
  refuses.

  **It is safe to run again.** Every step checks before it acts, so a run after a fix continues from
  where the last one stopped rather than repeating work. `--dry-run` prints the whole plan and changes
  nothing.

  Flags first, and it asks only for what it cannot work out - but **never when the input stream is
  redirected**, where it fails naming the missing flag instead of hanging on a question no script will
  answer.

  The `wp-config.php` rule moved into `WordPressSchemeTranslation`, shared with `enable`, so the two
  verbs cannot drift into disagreeing about whether a site is ready.

- **`wpshield site` - the verb that was missing, and the reason a first deployment produced nothing.**
  Nine verbs could check a host, install a service, put it in the traffic path, take it out, watch it
  and report on it. **None of them could tell the gateway which site to protect.** The operator had to
  invent `appsettings.Local.json` from an example, and a deployment that skipped it produced a gateway
  resolving only the shipped `.example` placeholders, a blank `watch`, and no way to tell why.

  ```
  wpshield site list
  wpshield site add --id peopleworks.example --hosts peopleworks.example,www.peopleworks.example \
                    --destination-port 8081 [--mode Monitor] [--no-restart]
  wpshield site remove --id <id>
  ```

  **It empties the `Sites` array in the installed `appsettings.json`, and that is necessary rather
  than tidy.** JSON configuration merges arrays element by element - including the nested `Hosts`
  array - so an overlay declaring one site leaves the surplus shipped entries live and routable. The
  gateway already refuses to start on exactly that mixture, real hostnames beside documentation
  placeholders, so writing only the overlay would have produced a service that will not start: a
  worse outcome than the one being fixed. Both files are backed up as `.bak` first, and a re-publish
  restores the shipped one.

  **It restarts the service by default.** Gateway configuration is read once at startup, so a saved
  file that nothing has re-read is a change that did not happen - the same shape of defect this
  project keeps finding. `--no-restart` is available and says plainly that the change is not live.

  Every refusal fires before a file is touched: a destination on IIS's public 80 or 443 (a loop, not
  a protected path), an unknown mode, an observe threshold above the block threshold, and a host
  already claimed by another site - which the gateway refuses to start on, and which is better said
  here than there.

  Verified end to end rather than by inspection: the generated configuration was written into a
  gateway's own directory and the gateway started against it, reporting
  `resolved 1 site(s)` / `Configured site. SiteId=peopleworks... Destination=http://127.0.0.1:8081/`.

- **`wpshield report` - a PDF over a window of the evidence log, the durable companion to `watch`.**
  Where `watch` is the live view, this reads the same JSON Lines files and produces the report an
  operator files or forwards: an executive summary, the findings broken down by rule and by site, the
  most-hit upload paths, and a **SHA-256 evidence appendix** that hashes every source file so the
  report can be tied to the exact log it summarised - the chain-of-custody shape the operator's own
  pen-test reports already carry. Rendered with QuestPDF, the same engine those reports use.

  `--since 7d` bounds the window, `--host` scopes to a site, `--log-file` reports on a single log
  pulled off a server, and `--out` names the PDF. It reads only: it opens each log for shared
  reading, hashes it, and writes one PDF where told - nothing else is touched.

  **It counts what the log contains, not total traffic**, and says so on the page: a boxed note
  records that a clean non-upload request is never logged, so the totals are findings, verdicts, and
  inspected uploads rather than a request rate the log cannot support. The same honesty `watch`
  keeps, now printed where a reader of the PDF would otherwise assume a total.

- **`wpshield watch` - a live console over the evidence log, and the first verb that only watches.**
  It tails the JSON Lines file the gateway already writes and shows findings and verdicts as they
  land - time, site, rule, score, and the action taken - with running counts and an
  events-per-second sparkline. Built on Spectre.Console, the .NET counterpart of the Rich/Textual
  console the operator already likes, so the operator surface stays a single .NET tool rather than
  growing a second language.

  It reads only: it opens the log for shared reading and never writes, never touches IIS, and never
  starts or stops the service. `--plain` (chosen automatically when output is redirected) makes it
  pipeable, `--host` filters to one site, `--from-start` replays the current file, and `--log-dir`
  points it at a log pulled from a server.

  **The counts are honest about what the log contains, which is the whole design.** A clean request
  that is not a multipart upload is never logged - the request-path pass returns before logging when
  there are no findings, and only an upload records an `Allow` - so there is no total request rate to
  show and the console does not invent one. It shows findings, observed, blocked, and clean uploads:
  every one a line the gateway actually wrote. The tail reader survives a half-written final line, a
  rotation mid-stream and a torn multibyte read, because it follows a file another process is
  appending to on a host that may be under attack.

- **`wpshield enable` and `wpshield disable`, and [ADR 0005](docs/en/adr/0005-putting-wpshield-in-the-path.md)
  is Accepted.** The last manual step of a deployment was three changes in IIS and the site's own
  application, in an order where getting it wrong takes a live site down - and it did.

  **The argument is not that typing is tedious.** A person types a rewrite rule, saves, and finding
  out whether the site broke requires them to check, notice, diagnose which of three changes did it,
  and undo the right one under pressure. `enable` applies the change, requests the site, reads the
  status code, and **has reverted before the command returns.** On the deployment this comes from,
  that window was hours.

  It changes only the per-site, individually reversible things: the loopback binding, the allowed
  server variable, and the rule - placed **first**, because below a catch-all it either never runs or
  runs against the already-rewritten URL, and both look like a working site.

  Every refusal is part of why it is allowed to exist. It **will not** touch `preserveHostHeader`,
  which is server-wide and would alter what sixty-five unrelated applications send downstream. It
  **will not** write `wp-config.php`, which is the site's own source - instead it reads it and refuses
  to proceed without the scheme translation, **which is what makes the verb unable to create the
  redirect loop it exists to prevent.** It takes exactly one site and there is no `--all`, because the
  reason these steps were manual is that they need a person looking at the site.

  `disable` is the rollback and is documented first, because an operator reaches for it when things
  are already going wrong. It sets `enabled="false"` rather than deleting the rule, so the ordering -
  the thing that is easy to get wrong and silent when you do - survives.

### Changed

- **Corrected: ADR 0004 and the README both claimed the rule set is WordPress-only. It is not, and
  the claim came from a grep that searched only for the prefixes it expected.** The command was
  `grep -rhoE '"(WP|FILE|MULTIPART)-[A-Z]+-[0-9]+"'`, and it reported back the three prefixes already
  written into it. **The measurement encoded its own conclusion** — the same defect as the preflight
  that reported checking a rule family it could not match, committed in the analysis that produced an
  ADR about exactly that defect.

  Read rule by rule instead: of eleven shipped rules, **one** is WordPress-coupled (`WP-PATH-001`,
  which matches `wp-content/uploads`, `upgrade` and `updraft` by name), **five** decide on the NTFS
  view of a filename and consult WordPress's `sanitize_file_name()` result as a second view that only
  adds findings, and **five contain no WordPress at all**. `WP-PATH-002` is the sharpest case: its
  directory list is `dist`, `build`, `_next`, `out`, `node_modules`, `bower_components`, `static`,
  `fonts`, `webfonts`, `img`, `images` — not one WordPress directory, `_next` is Next.js, and its
  `WP-` prefix violates the ADR's own exit condition 3 while already shipping.

  **The argument survives; the premise did not.** The gap is packaging (eleven rules in one assembly
  named for WordPress), labelling (one identifier that lies), and coverage — **nothing in `src/`
  outside the CLI mentions `.env`, `.git`, `.bak` or `.sql`**, which is the part that was always true
  and is what a scan actually sends at all sixty-six sites. ADR 0004 keeps its original Context
  wording with the error struck through and a dated correction above it, in both languages: an ADR
  that edits its mistakes away stops being a record. Its three exit conditions are restated against
  what is actually shipped.

  A figure now carries the corrected message in both ADR translations: sixty-six sites, two of them
  WordPress; the seven requests a scan sends at every one; the four — `.env`, `.git`, a backup, an
  admin path — that meet no rule, and the three that do. It says in one picture that the gap is
  coverage and packaging, not the rules being WordPress-only.

- **`AGENTS.md`'s IIS invariant is restated in terms of what it always meant.** It said *"never modify
  IIS, certificates, DNS, firewall rules, or Windows services automatically"*, and that was already
  not literally true: `wpshield install` creates the WPShield service, sets its identity and rewrites
  two directories' ACLs, and always did. What the line was protecting was never the list - it was the
  sixty-five other applications on a shared host. It now says so, and the old structural guard moved
  rather than disappeared: **exactly one type may commit an IIS change, every entry point on it names
  one site, and nothing may reach the server-wide proxy section** - asserted, not documented.


- **[ADR 0004](docs/en/adr/0004-what-wpshield-stands-for.md): WPShield now stands for *Windows Power
  Shield*, and the README says what that does not cover yet.** The name was regretted in the second
  week — *"debí llamarle IISShield o algo más, porque los ataques van a todos los sites aunque no sean
  WordPress"* — and the project has since been re-engineered rather than merely extended: the operator
  surface, the host triage, the brute-force work and the traffic path are all about Windows and IIS.
  ~~Only the rule engine is about WordPress.~~ *(Corrected — see the entry above. Ten of the eleven
  rules fire on a site that has never run WordPress.)*

  The measurement that decided it: the server this was built against runs **sixty-six IIS sites, and
  its own preflight detects two as WordPress.**

  Keeping the letters costs nothing — same URL, same namespaces, same artifact names, same service
  identity — but a name claiming Windows-wide protection while the rules cover only one application
  would be the same defect this project spent three days finding in smaller fonts: an installer that reported
  hardening a directory nothing wrote to, a preflight that reported checking a rule family it could
  not match, a gateway that reported itself healthy while writing no evidence. So the ADR names three
  exit conditions, and the first line of the README now states today's coverage rather than implying
  the name's.


- **`wpshield publish` replaces `Publish-WPShield.ps1`, which is deleted.** The migration ADR 0003
  set out is done except for the triage tool: **5,561 lines of PowerShell down to 2,893**, and what
  remains is the triage tool, the IIS lab and the harness that watches them.

  It now publishes **both** executables into one directory — the gateway and this tool — so an
  operator can run the install from the artifact itself. ADR 0003 claimed their runtime files are
  identical and the archive would not double; the verb **asserts that** rather than assuming it, and
  a real run confirms it: 356 files and 106.5 MB for two applications, against 350 files and 105.9 MB
  for one. Six extra files, not a second runtime. Any future change that made them diverge — a
  different target framework, a different runtime identifier — fails the publish instead of quietly
  adding a hundred megabytes to every copy over RDP.

  Everything the script refused, it still refuses: an output containing `appsettings.Local.json` is
  deleted rather than shipped, a binary whose version disagrees with `Directory.Build.props` stops
  the publish, and the artifact name still carries `RESEARCH-PREVIEW-NOT-FOR-PRODUCTION`, because an
  archive gets renamed and forwarded and unpacked months later by someone who never saw the page that
  said so.


- **`wpshield install` and `wpshield uninstall` replace their scripts, which are deleted.** With the
  preflight, that is **2,050 lines of PowerShell gone** and the total down from 5,561 to 3,065 - what
  is left is the triage tool, the publish script, the IIS lab and the harness that watches them.

  **The order is now asserted rather than read.** The defect that cost a day was an install that threw
  between registering the service and restricting the directories, leaving the gateway running as
  `LocalSystem` with an evidence log readable by every account on a sixty-six-site server - while
  every summary it had printed said otherwise. Behind `IInstallEnvironment`, a test states that the
  per-service SID is enabled before the ACLs are written, that the log directory reaches the
  configuration after the copy that would overwrite it, that a dry run performs no mutation at all,
  and that the web-root refusal fires before the first one.

  The uninstall guard is testable for the first time, and it is the one that matters most:
  **uninstalling is not a rollback.** With the rewrite rule still enabled, removing the service takes
  the site down. It refuses while it can see a WPShield rule - and refuses just as hard when IIS
  cannot be read at all, because collapsing "could not check" into "checked and fine" is the shape of
  the mistake that takes a site down during an incident.

  `sc.exe` is called through `ProcessStartInfo.ArgumentList`, and an empty argument is refused
  outright rather than passed. That is the exact bug Windows PowerShell 5.1 produced by silently
  dropping one.


- **`wpshield preflight` replaces `Invoke-WPShieldPreflight.ps1`, which is deleted.** 1,086 lines of
  PowerShell gone, and with them one of the two hand-written JSON escapers this project was carrying.

  **The point of the move is that the checks are now testable.** The PowerShell version could only be
  exercised by running it on a server that had IIS, ARR, URL Rewrite and the right failure conditions,
  which in practice meant it was exercised once, on production. That is how `PRE-018` shipped unable
  to match the WordPress permalink rule it existed to find, and how `PRE-019` passed on the very
  server where an unpacked copy of the gateway sat inside a web root. Both are now asserted from facts
  a test can state, along with the ARR switches, the `PRE-016` blocker and the rule that every blocker
  carries a remedy.

  Two things the PowerShell version got wrong are fixed in the move. The report is serialised by
  `System.Text.Json` rather than a hand-written escaper. And **the printed IIS instructions now carry
  all three changes** — the allowed server variable, the rewrite rule *with* its `serverVariables`
  block, and the `wp-config.php` translation — where before it printed the rule without the block and
  warned that the alternative was a redirect loop without naming what prevents it. An operator
  followed that output exactly and took a live site down with `ERR_TOO_MANY_REDIRECTS`.

  The CLI now parses arguments by hand rather than through `System.CommandLine`, reversing the first
  draft. The package is good and it does not answer `/?`, which is the form a Windows operator reaches
  for first; more importantly, SQLDiff, DBFSync and SyncJob already parse, help and exit exactly like
  this, and a fourth tool run by the same person at eleven at night should not have its own dialect.

### Added

- **`wpshield.exe`, and [ADR 0003](docs/en/adr/0003-operator-tooling-in-dotnet.md) recording why the
  operator surface leaves PowerShell.** The request came from the operator, not the maintainers:
  *"soy un usuario de .NET, acostumbrado a herramientas CLI con parámetros, ayuda con `/?`... y este
  proyecto está lleno de PowerShell para todo."* Measured, that was **5,561 lines of PowerShell
  against 9,831 of C#** — thirty-six per cent of the project — of which 1,264 lines are a hand-built
  test harness supplying what `dotnet test` supplies for free.

  Three of the ten defects found in three days of real deployment **cannot exist in C#**: an empty
  argument that Windows PowerShell 5.1 drops when calling `sc.exe`, a `-replace` emitting four
  backslashes where two were meant, and a native command's exit code leaking out of the harness so
  that it printed `All 71 checks passed` and failed the build with it. None was visible to any test,
  because there is no compiler.

  The decision is Option C: everything moves except the triage tool, which stays a single ASCII file
  because it runs on hosts that have no WPShield installed and are not trusted enough to install one.
  The first verb is `wpshield status` — is the service installed, **under which account**, where is
  its configuration, and is it writing anything down. Every one of those questions had to be answered
  by hand during the first deployment, and the account was the one nobody thought to ask: an install
  that threw at step 4 of 6 left the gateway running as `LocalSystem` while every summary it printed
  said otherwise.

- **Rate limiting, the HTTP half of the brute-force defence [ADR 0002](docs/en/adr/0002-host-level-brute-force-defence.md)
  decided on and nothing had built.** Two WordPress sites on one host recorded **40,779 requests to
  `wp-login.php` in thirty days**, from more than sixty addresses, and until now WPShield could see
  every one of them and count none.

  It is **targeted rather than global**, and that is the design rather than a limitation. One
  WordPress page view is dozens of requests, so a budget applied to everything is either set high
  enough to stop nothing or it throttles readers; the traffic this exists for went to the same
  handful of paths. The operator names them. The shipped rule covers `/wp-login.php` and
  `/xmlrpc.php` at ten requests per five minutes.

  It obeys the site's mode like every other control here: `Monitor` records what it would have
  refused and **forwards anyway**, `Block` answers **429** with `Retry-After`, `Disabled` never
  consults it. That is asserted through the real pipeline rather than assumed, because a limiter that
  refused traffic in Monitor would be the one component where Monitor is not Monitor.

  Budgets are partitioned by site, then rule, then the **resolved** client address. Keying them on
  the connecting peer would put the entire internet in one bucket under this traffic path, where
  every request arrives from a local proxy — the eleventh visitor of the day would be refused and a
  brute force would look like a busy afternoon. `Gateway:TrustedProxies` has to be configured before
  a rate limit means anything.

### Fixed

- **The gateway could not start with the configuration it ships with.** `GatewayOptions.Urls`
  defaulted to `["http://127.0.0.1:10000"]` in code, and the shipped `appsettings.json` set
  `Gateway:Urls:0` to the same address. `ConfigurationBinder` **appends** to an array property that
  already holds a value rather than replacing it, so binding produced two identical entries, Kestrel
  bound the port and then bound it again, and the process died with `Failed to bind to address
  http://127.0.0.1:10000: address already in use` — on a machine where that port was free. As a
  Windows service that is: starts, stops, restarts sixty seconds later, forever. It hid because it
  only bites when the configured port *equals* the default: an operator who set any other port got
  two working listeners and a spare nobody asked for, which reads as a harmless quirk. The one
  configuration that fails is the one that agrees with the shipped file. The default is now empty,
  and `GatewayConfigurationValidator` refuses duplicate listeners so the same mistake made by hand is
  a named error instead of a socket error naming a free port.

- **The installer left the gateway running as `LocalSystem` with unrestricted directories — on
  Windows PowerShell 5.1 only.** Setting the service identity passed
  `@('config', $name, 'obj=', $account, 'password=', '')` to `sc.exe`. **Windows PowerShell 5.1 drops
  an empty argument to a native command** rather than passing it as `""`, so `sc.exe` received a
  trailing `password=` with no value, rejected the command line with 1639 and printed its usage.

  The install threw there: step 4 of 6, *after* `New-Service` had created the service with its
  `LocalSystem` default and *before* the step that removes inheritance from both directories. What
  was left running was the gateway with the most privileged account on the machine, and an evidence
  log still inheriting `C:\ProgramData` — readable by every account on a host serving sixty
  applications, which is the exact condition `PRE-016` calls a blocker. The `password=` token is now
  omitted entirely, because a virtual account has no password, and `Invoke-ServiceControl` refuses an
  empty argument outright rather than letting 5.1 drop it silently.

  It survived because every way it was exercised was a way it could not fail: `-WhatIf` skips the
  call, PowerShell 7 passes the empty argument correctly, and CI parsed the file under 5.1 without
  ever running it. **CI now runs the whole script suite under Windows PowerShell 5.1 as well as
  PowerShell 7**, and the suite exercises the real `sc.exe` command line against a service name that
  does not exist — 1639 means the grammar is wrong, 1060 means it is right — which touches nothing
  and would have caught this.

- **The installer told an operator to install a file it had just installed.** Passing
  `-ConfigurationPath` copies `appsettings.Local.json` into place, and the closing notes then said
  "Put appsettings.Local.json in place" underneath the step that had done it. They now read back as a
  confirmation instead, and the printed health-check URL is read from `Gateway:Urls` rather than
  hardcoded to port 10000 - an operator who configured another port was being sent to test a port
  nothing listens on, and that failure looks exactly like a gateway that did not start.

- **`PRE-018` could not see the WordPress permalink rule — the one rule it exists to find.** It
  required `stopProcessing="true"` together with a regex catch-all of `.*`, `^(.*)$` or `.`, and a
  comment in the source asserted that the WordPress rule "has exactly this shape". It does not:
  WordPress writes `patternSyntax="Wildcard"` with `match url="*"` and no `stopProcessing` attribute
  at all. Run against a server with three WordPress sites, `PRE-018` reported nothing. The wildcard
  is now a catch-all pattern, and `stopProcessing` is reported rather than required, because it
  decides *which* failure happens rather than *whether* one does: with it, a WPShield rule placed
  after is never evaluated; without it, the rule still runs but against the already-rewritten URL,
  so every request reaches the gateway as `index.php` and the request-path rules see one path
  forever. Catch-all `Redirect` rules are excluded deliberately — the follow-up request is inspected
  normally, and flagging every `Force HTTPS` rule on a sixty-site server would bury the finding.

- **`PRE-019` could not see an unpacked copy of the gateway.** It compared the install path, the log
  path and a registered service's directory — and passed on the very server it was written for,
  while a copy of the gateway sat in `C:\inetpub\wwwroot\WPShield` writing its log there. All three
  inputs were correct; none described what was on disk, because the copy had been unzipped by hand
  and run from a console, which registers nothing. It now looks for `WPShield.Gateway.exe` in every
  served directory and its immediate children.

- **The preflight printed a configuration nobody could paste.** The suggested
  `appsettings.Local.json` carried `C:\\\\ProgramData\\\\WPShield\\\\logs`, because a .NET
  replacement string treats backslash as an ordinary character — only `$` is special there — so
  `'\\\\'` emitted four. Windows normalises the doubled separators away, so the configuration worked
  and only the text was wrong, which is how it survived. `Test-WPShieldScripts.ps1` now checks every
  backslash-doubling replacement in every script.

### Security

- **The gateway now refuses to start when it cannot write its log, and the installer writes the log
  path it hardened into the configuration the gateway reads.** These were one defect wearing two
  faces, and together they made a by-the-book installation produce no evidence at all, in silence.
  `Install-WPShield.ps1` created `C:\ProgramData\WPShield\logs`, removed inheritance, granted the
  service account modify and printed the path — and told the gateway none of it. The gateway read
  `Logging:File:Directory`, which shipped as the relative `logs`, resolved it against its content
  root and tried to write beside its own binaries: a directory the same installer deliberately
  leaves read-and-execute for that account, because a gateway that can overwrite its own executable
  is a persistence mechanism waiting for a bug. Every write failed. The failure was announced on
  standard error, which a Windows service has no console for — a comment in the source claimed the
  service host captured it, and that claim is why nothing was ever heard. In Monitor mode the log is
  the *only* artefact WPShield produces, so an installation in this state is indistinguishable from
  a quiet night. Startup now proves the directory can be written to before the host is built;
  runtime write failures still never refuse traffic, but now reach the Windows Event Log instead of
  a stream nobody reads.

- **Nothing of WPShield may be installed inside a directory IIS serves.** `Install-WPShield.ps1`
  refuses before it creates, copies or registers anything, and `PRE-019` reports the same condition
  for an install that already happened — checking the install path, the log path and the directory a
  registered WPShield service actually runs from, against `%SystemDrive%\inetpub` and every IIS
  site's physical path. Under a web root, `appsettings.Local.json` is fetchable over HTTP (`.json`
  is in the default IIS MIME map) and it names every host the gateway protects and the private port
  behind each; the evidence log sits in the tree IIS hands out, unserved today only because `.jsonl`
  happens not to be in that MIME map; and a webshell on a neighbouring site reads all of it with no
  HTTP request at all. WPShield was unpacked into `C:\inetpub\wwwroot\WPShield` on the server this
  project was built for and wrote its log there for a day. `-AllowWebRootPaths` overrides the
  refusal and warns.

- **A site destination on loopback port 80 or 443 is now refused at startup.** It passed every
  other check - it is loopback, and it is not a listener port - so the gateway would start, report
  itself healthy, and fail only when a real request arrived, which under this traffic path means
  failing on the live site with a connection error that says nothing about the real mistake. Under
  [ADR 0001](docs/en/adr/0001-production-traffic-path.md) IIS keeps the public ports and WPShield
  forwards to a *private* loopback binding, so 80 and 443 are by definition the wrong ones. Not
  hypothetical: it is the value an operator reached for when writing their first configuration,
  because 443 is the port they associate with the site.

- **WPShield now inspects the request line of every request, and this one is not from a threat
  model.** A WordPress site on IIS was found running six webshells, and its server logs held the
  exploitation traffic in full. Every request that reached one was an ordinary `GET` or `POST` to an
  existing `.php` file, and **not one carried a body** — so not one was visible to any rule this
  project had. M2 inspects `multipart/form-data` and nothing else: it can refuse a shell as it
  arrives, and it cannot see a shell that is already there being used. Three rules close that half.
  `WP-PATH-001` refuses an executable requested from `wp-content/uploads`, `upgrade` or `updraft`,
  which are data directories WordPress never routes execution through. `WP-PATH-002` refuses one
  requested from a build-output or asset-only directory — `dist`, `build`, `node_modules`, `static`,
  `fonts`, `images` and their kin — where a script is either an intruder or a packaging accident.
  `IIS-PATH-001` reports an unsafe path form as an observation. **Five of the six recovered shell
  locations reach the default block threshold from the request line alone; the sixth does not, and
  the test suite asserts that gap** rather than leaving it as an impression.
- **Paths are normalized to what a Windows web server resolves, in two views.** Case, backslash
  separators, traversal, empty segments, trailing dots and spaces, NTFS alternate data stream
  suffixes and control characters, all bounded in segment count and length. Every segment is checked
  and every extension position within it, because `cgi.fix_pathinfo` makes
  `/uploads/shell.php/logo.jpg` execute `shell.php` while the last segment is an image. A second view
  is built when one further percent-decode changes the path, because some IIS rewrite chains decode
  twice and `%252e%252e%252f` is inert until they do — the same reasoning that made the upload rules
  evaluate WordPress's filename rewrite alongside the Windows one.
- The pass runs **before anything reads a body**, so a refused request costs no buffer, no multipart
  parse and no sample — strictly less than a forwarded one — and applies to the overwhelming majority
  of traffic that carries no body at all.
- **`assets`, `css`, `js`, `media` and `vendor` are deliberately absent** from the asset directory
  list, and that absence is the reason `WP-PATH-002` can score 100. Older plugins genuinely serve
  generated stylesheets and scripts from PHP, and a security tool that breaks a working site gets
  switched off, taking the rules that were right with it.

### Fixed

- **Three defects in the host checks, all found by their first run on a real server.** They were
  written from a threat model rather than against a host, which is the mistake this project
  documents everywhere else. `TRIAGE-010` asked "does this task run an interpreter" and fired
  sixteen times on a clean server, every one of them Microsoft's own maintenance running `rundll32`
  against a system DLL - sixteen false positives and no true ones, which teaches an operator to
  skip the section. It now looks for an encoded or hidden command line, a binary somewhere a binary
  should not be, or an interpreter running something that is not part of Windows, and reports six on
  the same host, each with a named reason. `TRIAGE-011` reported nothing at all, because an empty
  `catch` had turned a failure into silence that reads exactly like a clean result; it now reports
  the failure, and fixing it exposed the failure underneath - `Get-LocalGroupMember` rejects the
  qualified name `BUILTIN\Administrators`, so the group is fetched by SID. `TRIAGE-015` used
  `Get-MpThreat`, which names a threat but returns no file paths, so it reported six threats without
  saying which file any of them was; it now joins `Get-MpThreatDetection` for the paths and times,
  and strips the `file:_` prefix Defender puts on them.

- **The installer's ownership step silently undid the permissions it had just applied.** It wrote a
  freshly constructed `DirectorySecurity` carrying only an owner, and `Set-Acl` writes that object's
  empty, unprotected DACL too - so the log directory went straight back to inheriting
  `C:\ProgramData` and its read for `BUILTIN\Users`, which is the exact condition `PRE-016` exists to
  report. **It could not fail on an unelevated machine**, because setting an owner needs
  `SeSecurityPrivilege` and the write threw before it did any harm; it only went wrong on an
  elevated install, which is the one place it mattered. CI found it on the first run. The descriptor
  is now read back with `Get-Acl` and modified, and a check pins that exactly one security
  descriptor is ever constructed.
- **The installer aborted at step five if it could not set a directory's owner.** Setting the owner
  needs a privilege that writing the permissions does not, so on a directory somebody else created
  the install would stop *after* copying the files and registering the service - the worst place for
  an installer to stop. The permissions are the control and still fail the install; ownership is
  defence in depth and is now attempted separately and reported when it does not work. Found by
  writing the test that exercises the ACL code against a real directory.
- **The triage tool's JSON escaper corrupted every Windows path it wrote.** Inside a `switch`,
  PowerShell's `continue` ends the switch and resumes the enclosing loop body rather than skipping
  it, so a matched character was escaped and then emitted again: every path separator came out as
  three backslashes and no parser would accept the report — which still looked fine to a person
  reading it. Rewritten with `if`/`elseif`, and the escaper now has a round-trip test of its own
  through a real JSON parser.
- **The triage tool could not read the one file most worth reading.** A name ending in a dot or a
  space cannot be opened through the ordinary Win32 path layer, which normalizes the name away
  before the request reaches NTFS — so the artifact whose name was itself the anomaly was also the
  artifact whose hash came back null. It now falls back to the verbatim `\\?\` form.
- **The synthetic backend in the integration suite could not serve any path containing a dot.** It
  used `MapFallback(handler)`, whose default `{**path:nonfile}` pattern rejects a path whose last
  segment contains one — the same defect this project already found and fixed in the gateway itself,
  surviving in the harness that was supposed to catch it. Every path in the suite was extensionless,
  so nothing noticed, and no test could have exercised `/wp-login.php` or a stylesheet even after the
  gateway was corrected.

### Added

- **ADR 0002 records where brute-force defence belongs**, prompted by a real measurement: 40,779 requests to `wp-login.php` across two sites in thirty days, on a host that also exposes RDP. The capability is worth having and **cannot live inside WPShield**, because a brute-force blocker's job is to modify firewall rules automatically and `AGENTS.md` forbids exactly that - the two safety contracts are inverses, not merely different. The HTTP half stays inline in M3, where the real client address is already resolved and where reacting is immediate rather than minutes late behind a log buffer; RDP, FTP, SMTP and SQL belong to a sibling project. The ADR also records the design problem that has to be solved first, which is not log parsing but **lockout**: a tool that blocks addresses will eventually block the administrator's own, and on a remote server there is no way back in.
- **The triage tool can look outside the web root.** `-IncludeHost` adds scheduled tasks, local
  accounts and Administrators membership, services running from temporary or web directories,
  autorun keys, executable content recently written into staging directories such as
  `C:\Windows\Temp`, and Microsoft Defender's own threat history. Added because the repository
  version was **narrower than the throwaway script it replaced**, in exactly the dimension that
  matters during a live incident: a webshell is a foothold, not the whole of it, and stopping a
  website does nothing about a scheduled task or an account. The summary always states whether the
  host checks ran, because a silently absent section reads exactly like one that found nothing.
- **An install kit: publish, install, uninstall.** `Publish-WPShield.ps1` produces a self-contained
  `win-x64` build with a SHA-256 beside it, refuses to package `appsettings.Local.json`, and checks
  the binary version against `Directory.Build.props`. Self-contained on purpose: the host WPShield
  is written for is a shared one, and somebody else's patch to a shared runtime must not be able to
  stop a security gateway. Not trimmed, because a trimmer removes types that configuration binding
  resolves by reflection and a gateway that will not start at 3am is worse than a large directory.
- **The service runs as the virtual account `NT SERVICE\WPShield`.** No password stored anywhere, no
  account to manage, and a per-service identity that can be named in an ACL. It gets read and
  execute on the program files - a gateway that can overwrite its own executable is a persistence
  mechanism waiting for a bug - and modify on the logs, and nothing else.
- **The install replaces the permissions on both directories rather than adding to them.** Three
  entries: SYSTEM, the local Administrators group, and the service account. Inheritance is disabled
  and the inherited entries are **discarded rather than copied**, because copying them keeps exactly
  the broad access this removes. Principals are granted by well-known SID, not by name:
  `BUILTIN\Administrators` is `BUILTIN\Administradores` on a Spanish Windows, and a script that grants
  by name silently grants nothing there.
- **Neither installer touches IIS, and that is now structural.** No binding, no rewrite rule, no
  proxy setting. Those changes take a live site down, they need a person looking at the site, and on
  a shared host they affect applications with nothing to do with WPShield. CI fails the build if an
  IIS-writing cmdlet appears in any script, or if a service-mutating cmdlet names a service with a
  literal instead of the script's own constant - the failure that guard prevents is somebody writing
  `Stop-Service 'W3SVC'` into an installer that runs on a host carrying sixty applications.
- **The rollback is documented as what it actually is.** Once the rewrite rule is live, **stopping
  the service does not bypass WPShield - it takes the site down**, because IIS keeps forwarding to a
  port with nothing behind it. The bypass is the rewrite rule. The uninstaller refuses to run while
  it can see an enabled WPShield rule, and refuses equally when it cannot read IIS at all, because
  "nobody could look" is not "there is nothing there" and on an uninstall that difference decides
  whether the site stays up. Logs are kept by default: an uninstall during an incident is the worst
  moment to delete the record of what the gateway saw.
- **Both installers support `-WhatIf`, and a preview does not require elevation.** Reading what an
  installer intends to do should not be harder to reach than running it, and during an incident the
  preview is what somebody needs first.
- **A preflight check, because the production traffic path has four ways to fail on the live site
  with an error that does not say what is wrong.** `scripts/Invoke-WPShieldPreflight.ps1` is
  read-only and changes nothing. Two of the checks are the reason it exists: **ARR's server-level
  proxy switch is off by default**, and with it off a rewrite to `http://127.0.0.1:10000` does not
  proxy - it returns 404 for every request with nothing in the log explaining why; and **ARR does
  not preserve the client `Host` header by default**, and WPShield resolves the site from that
  header and fails closed with HTTP 421, so the whole site answers 421 the moment the rule goes
  live. It also reports port ownership, the site inventory, existing rewrite rules that the WPShield
  rule must be ordered against, whether a service already exists, and whether unprivileged accounts
  can read the log directory.
- **Preflight reports the blast radius of its own remedy.** `preserveHostHeader` is a server-level
  setting with no per-site override, so fixing `PRE-008` changes the `Host` header that *every* ARR
  proxy on the machine sends downstream. `PRE-017` finds those other proxies - rewrite rules whose
  action is a `Rewrite` to an absolute URL - and names them before the switch is flipped rather than
  after something stops working. Added after a real run on a host with 65 sites, where the one
  blocker was `PRE-008` and one of the other sites was already an ARR reverse proxy to a container.
- **`PRE-018` reports catch-all rules that stop processing.** A rule with `stopProcessing="true"` and
  a `.*` match swallows every request before any later rule is evaluated, and **the WordPress
  permalink rule has exactly that shape** - so on a WordPress site the WPShield rule must be ordered
  first or it never runs, and the failure is silent: the site keeps working and nothing is inspected.
- **Preflight prints the configuration and the rewrite rule to use**, filled in from the sites it
  found, because those are exactly the values that get retyped and mistyped - and a mistyped
  hostname here is a 421 on a live site. The configuration is printed and never written: it belongs
  on that server, and a script documented as read-only stays read-only.
- **`PRE-016` is a blocker, not a warning.** `C:\ProgramData` is the conventional home for a log
  directory and its default ACL grants `BUILTIN\Users` read, so a WPShield log carrying request
  paths, rule hits and client addresses would be readable by every account on a server that runs
  other people's applications.
- **A triage tool, because a gateway says nothing about a site that was already compromised before
  it arrived.** `scripts/Invoke-WPShieldTriage.ps1` is the investigation that produced the rules
  above, generalized into something anyone can run: read-only, fully parameterized, discovering
  WordPress installations from IIS rather than assuming a layout. Nine checks, each traceable to
  something the incident actually showed — executables in data and asset directories, a `web.config`
  below the site root, names Windows accepts but does not store literally, PHP that can run what a
  request sends it, timestamp-named dropper markers, the creation-after-modification skew a
  mass-rewriter leaves behind, IIS log correlation per artifact, and a component inventory. It
  reads, and it never deletes, quarantines, renames, moves, repairs or executes anything: deleting a
  webshell before understanding how it arrived destroys the evidence and leaves the way in.
- **Every triage finding carries the verdict WPShield would return for a request to that file** —
  computed from the same directory lists, extension lists, summed scoring and thresholds the gateway
  uses. The run ends by counting how many artifacts the gateway would block and how many it would
  forward, and printing the second list in full. **A tool that only reported what its own product
  catches would be an advertisement**; this one prints the number that is sometimes not zero, and on
  the incident that produced it, was not. A fourth verdict, `not-applicable`, keeps `not-covered`
  meaningful: an uploaded `web.config` is remote code execution on IIS but not because anyone
  requests it, and folding it into the gap count would inflate the one number a reader acts on with
  a case no request-path rule could ever close.
- **Triage findings use the gateway's own log envelope**, field for field and timestamp format
  included, so a forensic report and a gateway log are read by one parser, sort together as text,
  and correlate on the same field names.
- **The triage report carries no file contents and nothing outside ASCII.** A report is written to
  be attached to a support thread or a public issue: one that reproduced the payload would
  distribute the webshell to everyone who read it, and a file name recovered from a compromised host
  can carry a control character or an ANSI escape sequence into a terminal, a log viewer, or a
  browser rendering an issue. Marker names, sizes, hashes and timestamps identify a file without
  republishing it.
- **CI now verifies the PowerShell scripts, which `dotnet build` never looked at.** They must parse
  under PowerShell 7 *and* under Windows PowerShell 5.1 — the version a Windows Server host has
  without anything installed on it — and they must be pure ASCII, because 5.1 reads a BOM-less
  `.ps1` as ANSI and a UTF-8 em dash becomes a typographic quote that silently breaks quote parity a
  hundred lines further down. That defect had already shipped a triage script that would not run.
  Both tools documented as read-only are additionally checked to have no write path but their own
  report, every copy of the JSON escaper is round-tripped through a real parser, and the triage tool
  is run end to end against a fixture reproducing the incident's directory structure, reaching the
  documented verdicts including the known gap. There is more than one copy of the escaper on
  purpose - each tool is a single file that has to work alone on a server where nothing may be
  installed - and testing every copy against the same cases is what keeps that duplication honest.
- **The triage tool's copy of the gateway's rule vocabulary is compared against the C# sources on
  every build.** It carries copies because it has to run on a server with no .NET runtime and no
  build of WPShield on it. Copies drift, and a drifted copy does not fail loudly — it quietly
  reports coverage the gateway does not have, which is worse than reporting nothing.
- **A JSON Lines log destination, because in Monitor mode the log is the only thing WPShield
  produces.** Until now every line went to the console, and under a Windows service the console is
  nowhere: a gateway could observe an entire rollout and tell no one. One JSON object per line, with
  both the rendered message and the structured fields, so the file is readable by a person tailing it
  and parseable by whatever aggregates it later. Rotation by size and by UTC date, retention by file
  count, and a bounded queue that **drops rather than blocks** when the disk cannot keep up — because
  blocking the request path on disk I/O turns a slow disk into an outage and an unbounded queue turns
  it into an out-of-memory failure, while dropping is the only one of the three the log can
  afterwards admit to. It does: the count of lost entries is written into the file as soon as the
  pressure clears. Disabled by default in code and enabled in the shipped `appsettings.json`, so a
  deployment gets a log while the test host, which configures itself in memory, never opens a file.
- **`WPShield.Logging`, a separate assembly, for one structural reason.** `AGENTS.md` requires the
  gateway's disk-freedom to be a property of the code rather than of a configured threshold, and a
  test enforces it by scanning the `WPShield.Gateway` assembly for any reference to `File`,
  `FileStream`, `Directory` or `FileBufferingReadStream`. That scan is assembly-wide and cannot tell a
  log line from a request body, so putting the writer in `WPShield.Gateway` would have forced the
  guard to be relaxed — and a guard relaxed once is a guard that erodes. The only code that opens a
  file now lives in its own assembly, which leaves the test exactly as strict as it was written and
  makes the claim stronger than an exclusion list could: the assembly that handles requests does not
  merely avoid the file APIs, it cannot name them.
- **The gateway runs as a Windows service** when the service control manager starts it, and is
  unchanged when anything else does. The content root is pinned to the installation directory before
  the host is built, because a service starts in `C:\Windows\System32` and the host refuses a content
  root that changes afterwards. The Windows Event Log is attached as a second destination, so a
  gateway that fails to start says why somewhere an operator will find it.

### Fixed

- **Log retention would have deleted the newest files of a busy day and kept the oldest.** Rotated
  names used a `-` ordinal, and `-` (0x2D) sorts before `.` (0x2E), so `wpshield-20260906-1.jsonl`
  compared as older than the `wpshield-20260906.jsonl` it actually succeeds. Found before the code
  shipped rather than after; the separator is now `_`, which sorts after the extension dot, and the
  ordinal is zero-padded so `_0002` stays below `_0010`.

### Security

- **`Gateway:TrustedProxies` makes the "never trust forwarding headers" invariant conditional, and
  narrowly.** ADR 0001 places WPShield behind IIS, where every request arrives from a local proxy;
  stripping every forwarding header there attributes every visitor to `127.0.0.1` and — the part
  that breaks a live site rather than degrading it — tells WordPress the request arrived over HTTP,
  so it generates `http://` canonical URLs, redirects and login targets behind an HTTPS site.
  Trust is now granted to a **peer address**, never to a header, and it unlocks exactly two headers:
  `X-Forwarded-For` and `X-Forwarded-Proto`. `Forwarded`, every other `X-Forwarded-*` variant, the
  whole client-address family, the `X-Original-URL` and `X-Rewrite-URL` path-override vectors and
  `X-WPShield-Request-ID` stay stripped from every peer, trusted included — a path-override header
  does not become legitimate because a proxy presented it, and the loop-prevention condition in the
  IIS rewrite rule depends on a client being unable to set the correlation header. The list is empty
  by default, which reproduces the previous behaviour exactly, so an operator who never configures it
  is never less safe than before.
- **The rightmost `X-Forwarded-For` entry wins, and trusted entries are deliberately not skipped.**
  A proxy appends the address it actually saw, so the rightmost entry is the only one the trusted hop
  wrote and everything to its left is client-supplied. The conventional right-to-left walk that skips
  entries matching a trusted proxy is the classic spoof: a client sends
  `X-Forwarded-For: 8.8.8.8, 127.0.0.1`, the skip steps over the trusted-looking entry, and the
  attacker has pinned their own address. WPShield resolves that request to `127.0.0.1`. Configuration
  accepts exact IP addresses only; a CIDR range is refused rather than unimplemented, because these
  entries decide whose headers become authoritative and a range one bit too wide hands that to
  strangers. A resolved scheme is a canonical `http` or `https` literal rather than the received
  bytes, so nothing attacker-controlled reaches `$_SERVER` even after the comparison succeeds.
- **The inspection engine now runs on gateway traffic.** Until this change it never had.
  `GatewayApplication` resolved the site, checked the request size and forwarded, and the
  `WPShield.Gateway` project did not even reference `WPShield.Rules.WordPress` — every rule this
  repository documents executed only from the `WPShield.Service` console demonstration. WPShield was,
  in practice, a reverse proxy with a size limit and an unknown-host rejection, while its own README
  described detection that never happened on a real request. `multipart/form-data` requests are now
  parsed, sampled, evaluated by all eight rules, and forwarded or refused according to the site's
  protection mode.
- **Routing could never have reached a WordPress upload.** `app.MapFallback(handler)` defaults to the
  pattern `{**path:nonfile}`, and the `nonfile` constraint rejects any path whose last segment
  contains a dot. That default is written for single-page applications; in a reverse proxy it is
  catastrophic and silent. Measured on this build before the fix, `GET /wp-login.php` returned 404
  from WPShield with the backend untouched while `GET /wp-login` returned 200 — so `/index.php`,
  `/wp-admin/async-upload.php` and every `.css`, `.js` and `.jpg` were never proxied, and the
  existing integration suite never caught it because all of its paths are extensionless. It mattered
  specifically for this milestone: WordPress uploads post to `/wp-admin/async-upload.php`, so the new
  inspection step could not have run on a single real upload no matter how correctly it was wired.
  The pattern is now explicit.
- Added a bounded multipart reader that fails closed on anything it cannot parse the same way the
  backend will. Exactly one `Content-Type` header line is accepted, because Kestrel does not reject
  duplicates and `HttpRequest.ContentType` joins them with `", "` — if WPShield parses one value
  while IIS or PHP parses the other, WPShield inspected a different request than the one that
  executes. Boundaries are limited to RFC 2046 `bchars` and 70 characters, keeping CR, LF, `"`, `;`
  and `\` out of the parser. A part carrying two `filename` parameters is refused, because this
  parser takes the first and PHP's takes the last. Both `filename` and `filename*` are read and each
  is inspected, because ASP.NET Core's own `AsFileSection()` prefers `filename*` while PHP reads only
  `filename`, so `filename*=UTF-8''photo.jpg` alongside `filename="shell.php"` is a request that is
  deliberately two files at once.
- **Exceeding a reader limit is itself a finding, never a silent forward.** File, field, part-header,
  boundary and file-name limits each have a default and a hard ceiling that configuration may lower
  and never raise, and hitting one is reported under the gateway pseudo-rule `GATEWAY-MULTIPART-001`.
  Had "the reader gave up" meant "forward it", an attacker could prefix a payload with twenty-one
  dummy files and buy an uninspected forward for the twenty-second — a zero-knowledge bypass of every
  rule WPShield ships.
- Added `FILE-TYPE-001`, which compares the final extension against the leading bytes: script text or
  an `MZ`/ELF header where a binary format was claimed scores 70, plain text scores 40, and neither
  blocks alone. The declared `Content-Type` deliberately never triggers it — browsers derive it from
  the same extension and curl, wp-cli, mobile applications and the plupload fallback all legitimately
  send `application/octet-stream` — so it is recorded as a four-state token and no attacker-supplied
  header text reaches a log.
- Added `PHP-CONTENT-002`, which detects the `GIF89a;`-plus-PHP polyglot that has defeated WordPress
  upload validation for a decade. It scores 85 and blocks alone, but fires only on structural proof:
  a `getimagesize()`-set signature at offset 0 plus a validated PHP marker that a bounded walk shows
  lies after the GIF trailer, after PNG `IEND`, after JPEG `EOI`, or beyond a BMP or RIFF declared
  length. It has to be a proof rather than a heuristic, because it is a strict subset of
  `PHP-CONTENT-001`, whose 75 is therefore always already on the board — so any co-firing score of 5
  or more crosses the block threshold and there is no score at which the rule is a moderate signal.
  A marker inside XMP, EXIF or a `tEXt` chunk is below the boundary and never searched, so a
  developer who uploads a screenshot of PHP code with the code in its caption gets an Observe from
  `PHP-CONTENT-001` and nothing from this rule.
- Block mode now refuses uploads instead of only recording them: 403 `upload_blocked` for a content
  decision, 415 `multipart_not_inspectable` for a body that could not be inspected, and 408
  `request_timeout` for a body that did not fully arrive. The 408 applies in Monitor too, on the
  precedent the 413 already set — a half-arrived body is not a finding but a request the client
  failed to deliver, and forwarding it would hand WordPress a body shorter than its declared
  `Content-Length`. Refusal bodies carry the request identifier and the triggering rule identifiers,
  and never the file name, the field name, the sample, the evidence, the site identifier, or the
  score. The identifiers are disclosed because the complete rule catalogue is already published here,
  so withholding them protects nothing an attacker cannot read while the cost falls entirely on a
  site owner staring at an opaque refusal. The score is withheld for the opposite reason: a binary
  allow/deny forces a blind search, while a numeric score turns evasion into hill-climbing.
- Fixed a header bug that had made two documented promises false. `HttpResponse.Clear()` is an
  extension method that clears the status code, the reason phrase **and the headers**, and both the
  413 and the 502 writers called it — wiping the `X-WPShield-Request-ID` and `X-Content-Type-Options`
  headers the first middleware had set. The README claimed every response, forwarded or generated,
  carried both. The 421 path never called `Clear()` and was unaffected, which is exactly why the
  inconsistency survived: it was invisible unless you compared two failure responses side by side.
  Every generated response now goes through one writer that re-sets both headers plus
  `Cache-Control: no-store`, so there is one place to review rather than four. A test asserts all
  three headers on a generated 403; the suite previously asserted the correlation header only on a
  forwarded 200, which is precisely why the gap went unnoticed.
- The request-body limit is now installed before the inspection step rather than immediately before
  the forward. A chunked body declaring no `Content-Length` would otherwise have been buffered
  without a limit — the exact hole that stream exists to close.
- Removed production topology from the public repository. The shipped `appsettings.json` had mapped
  two real hostnames to their internal IIS ports since the first gateway commit. Operator values now
  live in a gitignored `appsettings.Local.json` that is never copied into a published artifact.
- Startup now fails closed when real hostnames appear alongside the shipped documentation
  placeholders. JSON configuration merges arrays element by element, including the nested `Hosts`
  array, so a partial operator overlay used to leave example hosts active and routable.
- Closed four file name evasions that defeated `WP-UPLOAD-001`. `shell.php.`, `shell.php `,
  `shell.php::$DATA` and `photo.php.jpg` all reach disk as executable scripts on Windows but passed
  the previous extension check. Rules now match a Windows-aware normalization of the name.
- Added `IIS-CONFIG-001`, which detects a `web.config` upload. On IIS this converts an arbitrary file
  write into remote code execution without uploading a script, and no protection layer written for
  Linux hosting covers it.
- Added `IIS-UPLOAD-001` for extensions IIS executes: `.aspx`, `.asp`, `.ashx`, `.asmx`, `.ascx`,
  `.axd`, `.cshtml`, `.vbhtml`, `.razor`, `.svc`, `.soap`, `.rem`, `.asax`, `.master`.
- The gateway now strips the complete untrusted forwarding set rather than three headers. This adds
  every `X-Forwarded-*` variant by prefix, the RFC 7239 `Forwarded` header, the client-address family
  (`X-Real-IP`, `X-Client-IP`, `X-Cluster-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`,
  `Fastly-Client-IP`, `X-Azure-*`) and the path-override headers `X-Original-URL` and
  `X-Rewrite-URL`, which are authentication-bypass vectors against IIS URL Rewrite.
- Enforced bounded request bodies: a 6 MiB default, a 64 MiB configuration ceiling, early rejection
  of an oversized `Content-Length` and streamed enforcement for unknown-length bodies.
- Vulnerability reporting no longer depends on a single repository setting. `SECURITY.md` now
  carries an email fallback with a subject tag, because private vulnerability reporting is a setting
  that can be off — it is off today — and the advisory form it pointed at returns 404 to everyone
  who is not a maintainer. A security policy that forbids public issues while its only reporting
  route is dead leaves a researcher with nowhere to go.

### Added

- A `Gateway:Multipart` configuration section, and a bilingual document for it at
  [bounded multipart inspection](docs/en/m2-multipart-inspection.md) and
  [inspección multipart acotada](docs/es/m2-inspeccion-multipart.md), covering every limit and its
  ceiling, the Monitor/Block matrix with its status codes, the memory the buffered path now costs and
  the operator levers that bound it, and a section naming what M2 still does not do. Out-of-range
  values prevent startup rather than being clamped, because an operator who asks for
  `"MaximumFileCount": 100000` and quietly gets 100 has been told nothing. `SampleBytes` has a floor
  of 512, not 1: below that the text-versus-binary classification degrades and the two content rules
  would be disabled by a number that reads like a performance knob while the configuration still said
  `"Enabled": true`.
- `Gateway:Multipart:Enabled: false` as an operator escape hatch. It returns the gateway to pure
  streaming, and it logs a warning on every start while it is off, because a gateway with inspection
  disabled is a reverse proxy with a size limit and nobody should end up in that state without
  noticing.
- Project identity and figures: a hero image in light and dark, a social preview card, and the two
  figures the README argues with — the gap between the extensions a rule set written for Linux
  hosting watches and the ones IIS executes, and how host resolution fails closed on an unknown
  `Host`. Every figure carries paragraph-length alternative text stating its argument rather than
  naming the picture. Until now the README argued only through mermaid, which no screen reader
  reads and which does not render outside GitHub.
- A project site at `site/index.html`, published by `.github/workflows/pages.yml`, for the evaluator
  who will not read a four-hundred-line README. It is also the one surface where the
  not-approved-for-production framing is unmissable instead of a callout to scroll past.
- A release workflow on `v*` tags. It runs the full suite, refuses to publish when the tag and
  `<Version>` disagree, starts the published gateway on loopback and requires it to report ready and
  print its resolved site table before anything ships, publishes a SHA-256 checksum beside the
  archive because these builds are not code signed, and marks every release a prerelease so the
  "Latest release" link never points at a runnable research preview. NuGet packages, a .NET tool and
  a container image are deliberately not published, and the workflow records why.
- `<Version>0.2.0</Version>`, assembly ownership metadata, deterministic builds and Source Link in
  `Directory.Build.props`. Every assembly previously took the SDK default and reported
  `AssemblyVersion 1.0.0.0`, so a `WPShield.Gateway.dll` sitting on an operator's disk announced
  itself as version 1.0 of a component the README calls a research preview. Source Link answers the
  question that matters before a binary goes into a request path: was it built from the commit I
  read?
- The complete Contributor Covenant 2.1, with a named enforcement contact and a section specific to
  this project — never paste a real hostname, credential, customer log or working payload into an
  issue, and offensive use of the project is itself a conduct violation. The previous file claimed
  adherence in five lines and named nobody to report to.
- `NOTICE.md`, which states that the project is independent of Microsoft, of Automattic and of every
  plugin vendor, names the third-party marks the documentation uses, and records that the rules
  encode publicly-known attack surface while no working exploit code is distributed.
- A Spanish translation of the threat model at `docs/es/modelo-de-amenazas.md`. It was the only
  substantive user-facing document without a Spanish counterpart, in a project whose own rule is
  that user-facing documentation exists in both languages.
- `docs/README.md`, a bilingual index of everything under `docs/`, carrying the same list as the
  README so a reader who opens the folder and a reader who arrives from the README see the same set.
- `NormalizedFileName`, which reproduces the collapse Windows performs on write and exposes every
  extension segment plus a flag for each anomaly removed.
- `WP-UPLOAD-002` for executable extensions disguised behind a benign one, and `FILE-NAME-001` for
  structural anomalies including reserved Windows device names.
- Architecture decision record [ADR 0001](docs/en/adr/0001-production-traffic-path.md), which decides
  how production traffic reaches the gateway on a host where IIS already owns ports 80 and 443, and
  specifies the `Gateway:TrustedProxies` design that M3 rate limiting depends on.
- Bilingual documentation for upload rules and operator configuration.
- Community infrastructure: CodeQL analysis, issue forms including a dedicated false-positive report,
  `SUPPORT.md` and this changelog.
- A Linux CI job that builds and tests `WPShield.Abstractions`, `WPShield.Core` and
  `WPShield.Rules.WordPress`, verifying the platform-independence the project claims.
- A formatting CI gate, and a `.gitattributes` that pins line endings to LF so the gate behaves
  identically for Windows, Linux and macOS contributors.
- Multi-site laboratory gateway on loopback with strict startup validation, health endpoints,
  privacy-safe `502` responses, request correlation identifiers and synthetic integration coverage.
- Explainable inspection engine with stable rule identifiers, scoring, and Monitor, Block and
  Disabled protection modes.

### Changed

- **The "avoid buffering complete uploads in memory" invariant was restated rather than quietly
  broken.** `AGENTS.md` carried that line and `ROADMAP.md` carried "parse multipart requests without
  buffering complete uploads or writing them to disk". Both predate Block mode existing. To block,
  the gateway must decide before forwarding; to forward, it must read the body a second time; and a
  network stream cannot be read twice. The choice was between buffering a multipart body and having
  no Block mode for uploads at all. What is guaranteed now is narrower and checkable: **never to
  disk**, **never unbounded**, and **only for multipart**. The buffer is a pooled in-memory structure
  that contains no file API at all, so disk-freedom is structural rather than a threshold value a
  future edit could raise — `FileBufferingReadStream` was rejected for precisely that reason, since a
  guarantee a contributor can undo by changing one number is not the guarantee an unqualified "do not
  store suspicious uploads on disk" asks for. Chunks are 64 KiB because `ArrayPool<byte>.Shared`
  rounds a 6 MiB rental up to 8 MiB, wasting a third of it and parking a large-object-heap allocation
  per concurrent request. `AGENTS.md` also gained the three invariants this milestone froze:
  non-multipart traffic must never pay the buffering cost, a reader limit breach must fail in the
  safe direction, and inspection evidence uses the normalized name only.
- `THREAT_MODEL.md` grew from twenty-one lines of unadorned bullets into thirteen numbered threats,
  each stating the attacker capability assumed, the rule identifier or gateway behavior that answers
  it, its status, and what stays unmitigated — followed by the safeguards, the residual risk and the
  assumptions that would invalidate the whole model. It had not been touched since the project
  became Windows-specific, so `web.config` as remote code execution, the extensions IIS executes,
  the Windows file name collapse and the path-override headers — the four things recent commits were
  written to address — were all missing from the document that the README, `SECURITY.md` and
  `AGENTS.md` point at as this project's security reasoning.
- The internal Spanish master plan moved from `DEVELOPMENT_PLAN.md` at the repository root to
  `docs/es/plan-de-desarrollo.md`. Two plans sat at the root with nothing saying which one governed;
  the moved file now states that `ROADMAP.md` wins wherever the two disagree. Its section that
  reproduced `AGENTS.md` verbatim was replaced by pointers to the live files: that copy had aged
  into "do not trust inbound X-Forwarded-* headers" long after the gateway began stripping the whole
  untrusted set, and an agent following the plan literally would have reopened a hole that was
  closed on purpose. Instruction files get exactly one copy each.
- The issue chooser no longer routes people to features that are switched off. Private vulnerability
  reporting and Discussions are both disabled on the repository, so both contact links were dead
  ends for anyone who is not a maintainer. They now point at `SECURITY.md`, which carries the
  private form and the email fallback, at operator configuration for the questions that do not need
  an issue, at the privacy rules in `SUPPORT.md` — a pasted log is the mistake this project's issues
  will attract — and at the vendors who own a WordPress or plugin vulnerability, which
  `SECURITY.md` already declares out of scope here.
- The pull request template gained the reasoning the reference projects put in theirs: prompts under
  every heading, a checklist whose items state why they exist, and conditional sections for a change
  that adds a rule and for a change that touches a figure or the landing page. It is also now named
  `PULL_REQUEST_TEMPLATE.md`, matching the sibling repositories.
- Configuration is no longer watched for changes. Options were validated once and captured for the
  process lifetime, so `reloadOnChange` promised hot reload that never happened. The gateway now logs
  its resolved site table at startup instead, making effective routing visible on every run.
- Rule evidence reports the normalized file name rather than the raw client value, so a name carrying
  control characters cannot reach a log consumer intact.
- GitHub Actions are pinned to commit SHAs rather than mutable tags.
- Test coverage grew from 42 to 475, including the evasion table as regression coverage, a
  benign-upload suite that must stay silent across every rule, engine-level scoring calibration, and
  end-to-end upload coverage against real synthetic backends: malformed and truncated bodies, Unicode
  and bidirectional-override file names, cancellation, client disconnect mid-upload, every limit,
  per-site mode isolation, and assertions that no raw name, sample, query string or header value
  reaches a log line or a refusal body. Two structural tests assert that reading bodies of every
  shape creates no file on disk and that the gateway assembly references no type that could write
  one.

### Removed

- `BOOTSTRAP-MANIFEST.txt`, a generated list of the files the project was scaffolded with. It had
  already missed forty-three tracked files, including every security-relevant one added since —
  `NormalizedFileName`, the IIS rules, the gateway validator, the ADRs and two entire test projects.
  `git ls-files` is the manifest, and it is never stale. A stale inventory in a security repository
  invites a reader to treat it as authoritative.

### Known limitations

- Host facts do not measure outbound connections from web worker processes yet: a snapshot misses a two-second callback.
  They get their own ADR and sensor. Host facts run in `evidence collect` only, not yet in the service-hosted collector.
  The exposure verdict reads the Windows Firewall rules and leans open when unsure (with the owner unknown, a program-scoped
  allow rule is taken to apply and a program-scoped block rule is not; a remote-address list other than `*` or `Internet` reads as restricted); WFP filters from
  other products are not considered.
- **A per-user firewall rule is taken to apply to every listener but `System`'s,** because the user a listener's process
  runs as is not read. On a workstation with store apps, their per-user "any port" rules make most listeners
  `open-to-any` and are named under each red port; on a server without them nothing changes. Reading the process's user
  would narrow it.
- **Web evidence is read by `wpshield evidence collect` only.** The collector the gateway hosts as the service does not read IIS logs yet: the IIS configuration reader lives in the CLI, and the service account would first need the manual read grant on the log folders.
- **On a site without WordPress, every PHP file that answers is a `WEB-OBS-001` observation, legitimate PHP included.** That is why an observation decides nothing; the first week measures how much it catches.
- **A request whose attack is in its query string is invisible to the web evidence,** because the query is never read. Inspecting it without storing it is the gateway's job.
- **The triage tool does not know about the exposure family yet.** Its model of the gateway covers
  `WP-PATH-001`, `WP-PATH-002` and `IIS-PATH-001`, so a request the gateway now refuses - a `.env` on
  disk, `vendor/phpunit/.../eval-stdin.php` - reads as `not-applicable` or `not-covered` in a triage
  report, and a `phpinfo.php` it now observes reads as `not-covered`. That is the less harmful
  direction - the report understates coverage rather than inventing it - but it is exactly the drift
  the vocabulary check exists for. The list-shaped parts (`vendor/phpunit`, the credential and
  `phpinfo` names) can join that check; the shapes, such as a `.env` segment in any position, need a
  different guarantee.
- `wpshield audit` covers IIS only. It does not yet verify module or system binary signatures (most
  Windows binaries are catalog-signed, which .NET has no API to check), read the host beyond IIS -
  WMI subscriptions, cleared event logs, open firewall rules, Defender - or look for a web shell's
  signature in the IIS logs. Listening ports and Remote Desktop logon outcomes are read by
  `wpshield network-monitor`, not by the audit. Membership in the local Administrators group is
  direct only, and deny entries are compared by group rather than by mask. Its checks are tested
  against constructed snapshots; the reader that builds a snapshot from a live server has not yet
  run against a real IIS host. See [Audit](docs/en/audit.md#what-it-does-not-check-yet).
- `PHP-CONTENT-001` searches a bounded UTF-8 sample and can be evaded by placing the tag beyond the
  sample window, encoding as UTF-16, or splitting it across the boundary. It is a supporting signal,
  never a sole reason to block.
- An embedded executable extension cannot be distinguished from a benign name such as
  `readme.php.txt` by name alone. Stay in Monitor mode until you have reviewed your own traffic.
- **Only `multipart/form-data` bodies are inspected.** Urlencoded forms, JSON, XML-RPC,
  `application/octet-stream` PUTs and other `multipart/*` subtypes stream through untouched, as do
  form field parts within a multipart body, which are counted but never sampled — sampling them would
  fire `PHP-CONTENT-001` on every WordPress post body containing a code snippet.
- **Archive contents are never opened.** A `.zip` plugin or theme carrying a webshell is not
  detected, and installing a plugin is a genuine WordPress upload path. This is the largest single
  gap and no milestone is assigned to it yet.
- **Buffering is a new denial-of-service surface, and it is a real regression.** Before this
  milestone the gateway held no per-request body memory. A multipart request now holds roughly
  6.15 MiB at the defaults for up to 30 seconds, and nothing bounds how many may be buffered at once:
  `KestrelServerLimits.MaxConcurrentConnections` is unlimited by default and the gateway sets only
  `MaxRequestBodySize`. `Gateway:MaximumRequestBytes` and `ReadTimeoutSeconds` are the levers that
  exist today; an explicit bound is M3 work. The loopback-only restriction has changed character
  accordingly — it used to be a statement about project maturity, and it is now also the only thing
  bounding this memory.
- **Three conditions will meet legitimate traffic before an attacker.** A boundary of 71 to 128
  characters is refused by WPShield although Kestrel and probably PHP accept it; a 30-second read
  deadline against a 6 MiB body implies a sustained floor of roughly 205 KiB/s, so a slow mobile or
  satellite client uploading a full-size image can receive a 408; and a page builder or form plugin
  that posts a large form *with* a file attached can exceed the 200-field default. Each logs at
  Warning with the observed value in Monitor mode, which is the whole reason Monitor is the default.
- `FILE-TYPE-001` is silent on unrecognized bytes by construction, because with a 6 MiB request cap
  every large media upload arrives as plupload chunks and chunk 2 onward has no signature at
  offset 0. The cost is a UTF-16 webshell without a byte order mark, and a marker past the sample
  window. `PHP-CONTENT-002` proves only the minimal-carrier polyglot; on a real photograph the JPEG
  `EOI` sits far past the sample window and the rule stays silent.

[Unreleased]: https://github.com/peopleworks/WPShield/compare/ef3eeafdd42a2a7e4d61607b8d1c4b715a5c9f9c...HEAD
[0.3.0]: https://github.com/peopleworks/WPShield/compare/81ab7500e8446e86c64a30640dc61f9f020c2693...ef3eeafdd42a2a7e4d61607b8d1c4b715a5c9f9c
