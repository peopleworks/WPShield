# Operator reference

[Español](../es/referencia-operador.md) · [Documentation index](../README.md)

## Choose an operator task

| Question | First command | Requirements and evidence |
| --- | --- | --- |
| Which build am I running? | `wpshield version` | Prints the version and the commit the build came from, such as `WPShield 0.3.0 (commit 9f82520)`. Every package of a release line says the same version, so the commit is what tells an old copy from a new one. PowerShell runs `wpshield.exe` from the `PATH` unless you type `.\wpshield.exe`; `(Get-Command wpshield.exe).Source` shows which copy it runs. |
| How is the server doing right now? | Open the desktop monitor's **Command center** | The home view shows collector and sensor status, logon and web activity, server health, IIS posture and firewall exposure from the evidence store. Select a tile for details. [Command center](#desktop-command-center) |
| Which rule fired on my IIS-hosted WordPress site? | `wpshield watch --plain` | Start the gateway in Monitor on loopback and read its evidence log. [Request evidence](request-evidence.md) |
| Which local ports are in use? | `wpshield network-monitor --listeners` | Use `--protocol tcp --local-address 127.0.0.1` to find sockets bound to IPv4 loopback. Add `--port-hints` for conventional port names or `--owners` for the observed PID. [Listener inventory](network-sensor-design.md#local-listener-inventory) |
| Can I see local ports in a window? | `dotnet run --project src/WPShield.Desktop -c Release` | Browse TCP listeners and bound UDP sockets in a Windows desktop window, with the process name when its start time confirms the observed PID. Search by address, port, PID, process or port name. [Desktop monitor](network-sensor-design.md#desktop-monitor) |
| Who is trying to log in to this server? | Open **Attacks** in the desktop monitor | Failed Remote Desktop, SMB and network logons, and failed SQL Server logins from the network, from the last 24 hours, then live: totals, a timeline, one row per source address and a slide-in detail with the accounts tried and other attackers in the same network. **7 d** and **30 d** read the WPShield service's evidence store. Needs administrator rights, and says so instead of showing an empty board. [Attacks view](network-sensor-design.md#attacks) |
| What did IIS record for each site and address? | Open **Attacks → Web** in the desktop monitor | Check coverage and remedies, then filter by period or site. Select an address to see rules, observations and cleaned paths. [Desktop Web tab](#desktop-web-tab) |
| Which networks account for most failed logons or web attack signals? | Open **Attacks → Networks** in the desktop monitor | Compare **Logons**, **Web** and networks observed in **Both** channels. [Desktop Networks tab](#desktop-networks-tab) |
| Is SQL Server being attacked? | Open **Attacks** (its **Type** says `SQL`), or `wpshield attacks` | Failed SQL Server logins from the network, from every instance's Application log event 18456, counted with Windows logons and decided on by the same engine: an address adds up across both, an account belongs to its service. The login names are kept like account names, the reason text never. The **SQL Server logins** chip in **Protection** says whether they are being recorded, and `wpshield attacks` says on its own line when they were not. Both warn when an instance is set not to write failed logins, which looks like one nobody attacks: `wpshield host sql` names it and says how to [correct it](host-facts.md#does-sql-server-write-its-failed-logins). A login from the host itself is not read. [ADR 0009, amendment 3](adr/0009-deciding-what-to-block.md) |
| Who attacked this server last week? | `wpshield attacks --range 7d` | Totals and top source addresses from the evidence store, or one address's history with `--source`. Says when an answer comes from hourly aggregates and lists unrecorded time as "no data", never zero. Elevated prompt; `--json` for scripts. [Attack history](network-sensor-design.md#attack-history-from-the-command-line) |
| What did the web logs show: who probed my sites, and did a PHP file answer that should not? | `wpshield web --range 24h` | The WPShield service collects from each site's readable IIS W3C log. The command shows coverage, remedies, hourly totals, path rules and observations. Use an elevated prompt with optional `--site`, `--source` or `--json`. Use [`--site` with `--markdown`](#wpshield-web) for a report that omits source addresses. [Web evidence](network-sensor-design.md#web-evidence-from-the-iis-logs) |
| Which pools run as an administrator, which web sites run PHP, and which web roots are broadly writable or overlap FTP folders? | `wpshield audit` (elevated) | Lists which WordPress sites should keep PHP and warns when other web sites run it, including through site-level mappings. For pools that use a named account, move every pool off the account before changing its password. Apply the remedies by hand. [Audit](audit.md) |
| Is this one site safe to run here, before or after I put it behind WPShield? | `wpshield audit --site "<name>"` (elevated) | The same checks, kept to that site: its pool (administrator, shared built-in account, shared with other sites), its folder, its PHP, any site that answers any host name over its folder, FTP overlaps, and the server settings it runs under. Records nothing. `wpshield setup` ends with it. [Audit](audit.md#seen-from-one-site) |
| How is this server doing: restarts, posture, exposure, sessions, what it runs? | `wpshield host` (elevated) | The host facts the collector snapshots (ADR 0013): health with unexpected restarts and their bugcheck codes and the patch level (build, kernel version, last cumulative update and the days since), IIS sites, the audit's posture ("pools as an administrator: N of M"), listening ports with their exposure *by the Windows Firewall rules* (red for SMB, RPC, SQL Server, MySQL, PostgreSQL, VNC and WinRM open to any address, each with the rules that open it), how far back the System, Security and Application logs reach and what fills them, RDP sessions with their source address and each logon marked when its address failed 5 or more times the day before (`sessions`), your own Windows Firewall block rules with their ports and addresses (`blocks`), whether each SQL Server instance writes its failed logins (`sql`), and non-Microsoft accounts, services (flagged when stuck in a start loop) and tasks with what changed. Arguments are never stored, only flags; account full names are only compared, never stored. Every fact shows its age and status; `--live` reads now and writes nothing; `--all` adds the rules behind every open port (`ports`) or the quiet Microsoft tasks (`inventory tasks`). Read-only: nothing on the server changes. [Host facts](host-facts.md) |
| What would WPShield block, and why? | `wpshield decisions --active` | The decision engine's records in Monitor: nothing is blocked. `would-block`, `protected`, `refused`, `report` and `expire`, with the rule, the counts and the expiry; without `--active`, a range of them with its coverage. Thresholds and the allow-list are `defense.*` settings. Elevated prompt; `--json` for scripts. [Decisions](network-sensor-design.md#decisions-monitor) |
| What should I block myself, and how? | `wpshield proposals` (elevated) | ADR 0014. Proposals built over the engine's would-block decisions: a target the engine decided against is `proposed` when it attacked on `proposals.return_days` (2) distinct days, active or not, or when it was observed for `proposals.observe_days` (7) and is still active within `proposals.still_active_hours` (48); two proposed addresses of one /24 or /64 become one proposal for the network. Never proposed (`refused`): anything on your allow-list, this host's addresses, a private range, an address holding a Remote Desktop session, or anything when the session table cannot be read. `blocked` when one of your rules covers it: group `WPShield`, a name starting with `WPShield`, or a name you list in `firewall.rule_names`. `--commands powershell` or `netsh` prints each block with its undo and a review date (`--ports 3389` limits it); `--export cidr` or `csv` prints the list for a provider's network firewall. **The command never changes the firewall: you run what it prints**, or block from the desktop with a right-click ([ADR 0015](adr/0015-blocking-from-the-desktop.md)). |
| Can I block an attacker where I see it? | Right-click it in **Attacks**, then **Block in the firewall…** (elevated) | ADR 0015. After a confirmation, WPShield creates one inbound block rule for that address, or its /24 or /64, in your group `WPShield`, and reads it back. **Remove my block…** undoes it. [Block from the desktop](#block-from-the-desktop) |
| Can I block the addresses that attack my sites, with a switch? | `wpshield proposals --web` (elevated), or **Attacks → Web block list** in the desktop | ADR 0014, amendment 8. The web block list: an address that sent at least `proposals.web_min_requests` (2) distinct requests, by site and path, that a rule scoring 100 on its own matched (`.env`, `.git`, IIS configuration, credential stores, backup copies, PHPUnit, code in an ASP.NET cookieless path, a script under `uploads` or in an asset folder), within `proposals.web_days` (7). Observations, the rules that observe at 30, sites in `http.proxied_sites` and protected addresses never count; the allow-list, this host, private ranges and Cloudflare's addresses are refused. It all goes into **one rule of yours, `WPShield web`, TCP 80 and 443 only**, so it can never cut Remote Desktop, SMB or SQL Server. `--commands powershell` prints the line that creates or refills it (at most 1,000 addresses; never an empty list; save the output to a `.ps1` and run that, the line is long) and, as comments, the switch: `Disable-NetFirewallRule -DisplayName 'WPShield web'` turns it off and keeps the list, `Enable-NetFirewallRule -DisplayName 'WPShield web'` turns it back on. The list says whether the rule exists, whether it is on and which addresses it already holds. A block lasts about `proposals.web_days`: a blocked address sends no more requests, so it leaves the list at a later apply, and comes back after two distinct requests. It never counts as the block of an address that tries logons. The desktop shows the same list, with **Apply now…**, **Save script…** and the switch to copy ([Desktop web block list](#desktop-web-block-list)), and the analyst knows where each address stands. **You run the commands; only Apply now… changes the rule for you, after you confirm, and there you can let WPShield [keep it up to date by itself](#keep-the-web-block-list-up-to-date-by-itself).** |
| What is WPShield doing on this server right now? | Open **Protection** in the desktop monitor | Whether the collector is recording (from the evidence store), the `WPShield` service beside it (read only), the mode (Monitor: nothing is blocked), which sensors record, and the decision engine's records in force, of the last 24 hours and of 30 days, with search. Every count is `—` when nobody could look, never 0. [Protection](network-sensor-design.md#protection) |
| Can I label or allow an address where I see it? | Select it in **Attacks**, then **Label…** or **Allow…** | Sets that exact address's label, or adds the exact address (never its network) to `defense.allow` after a confirmation that says the engine will never decide against it and warns with counts when it looks like an attacker. Needs elevation and a reason, recorded like a Settings change. [Label and Allow](network-sensor-design.md#attacks) |
| How do I name my office's address? | Open **Settings** in the desktop monitor, or `wpshield settings set labels.addresses --value-file labels.json --reason "..."` | Labels appear next to matching addresses in `wpshield attacks` and the Attacks view; they never allow or block. The window edits every setting without a JSON file; **My current connection** adds the address this server sees for your Remote Desktop session. Changing a setting needs elevation and a reason, is recorded with who and why, and says when it takes effect. [Settings window](network-sensor-design.md#settings-window) · [Settings](network-sensor-design.md#settings) |
| Who is trying to log in to this server? | Open **Attacks** in the desktop monitor | Failed Remote Desktop, SMB and network logons, and failed SQL Server logins from the network, from the last 24 hours, then live: totals, a timeline, one row per source address and a slide-in detail with the accounts tried and other attackers in the same network. Needs administrator rights to read the Security log, and says so instead of showing an empty board. [Attacks view](network-sensor-design.md#attacks) |
| Can I ask an assistant who attacked this server? | `wpshield mcp`, started by Claude Desktop or Claude Code | A read-only MCP server over the evidence store: totals, top sources, one address's history, a timeline, coverage and block decisions, the IIS log evidence, whether your own firewall rules already block each source, and the host facts (health and unexpected restarts, IIS sites and posture, listening ports, RDP sessions, accounts, services and tasks) from the collector's snapshots. Opens no port and changes nothing. The assistant must run elevated on the server, and its answers go to its model provider; account names only if you allow them (`mcp.detailed_records`), and this server's own names only if you allow them (`mcp.host_details`). [MCP server](mcp-server.md) |
| What is most critical on this server today? | Press **Daily review** in the desktop's command center, or run `wpshield analyst daily` | The AI analyst looks at eight areas of the whole server over the last 24 hours and gives each one a state, the most critical first. An area nobody could read says so. In the desktop nothing is sent until you press **Send**. It is an opinion, not evidence, and needs the analyst turned on. [The daily review](analyst.md#the-daily-review) |
| Can WPShield tell me by mail when it needs me? | `wpshield notify setup`, `notify test`, then `notify task` (elevated) | ADR 0017. A bare signal through your own mail server: a Remote Desktop logon after many failures, WPShield stopping, IIS sites nobody is reading, the web list's task needing you, and the day's counts. Kinds and counts only, never an address, an account or a site. You create the task `WPShield notify` yourself from the printed line; its last result is the run's exit code. [Mail signal](mail-signal.md) |
| Can WPShield itself write me a digest of the attacks? | Open **Analyst** in the desktop, or run `wpshield analyst digest` after `wpshield analyst status` | An optional AI analyst, off by default, with Anthropic, OpenAI, Ollama or the PeopleWorks Relay. Ollama needs no key. Other providers read it from your account's environment or Windows Credential Manager. The desktop previews guided questions before you choose to send them. Evidence goes to the provider you choose. It never blocks or changes anything, and each report is an opinion, not evidence. Requires elevation. [AI analyst](analyst.md) · [OpenAI setup](analyst.md#openai-setup) · [Ollama setup](analyst.md#ollama-setup) |
| How busy is one network adapter? | Open **Adapter traffic** in the desktop monitor | Compare received and sent bytes per second for one Windows interface. Works without Npcap. [Adapter traffic](network-sensor-design.md#adapter-traffic) |
| How much traffic involves selected TCP or UDP ports? | Open **Port traffic** in the desktop monitor | Type ports or add them from the port list, then select a capture adapter. The chart shows observed IP bytes per second and coverage for each interval. Requires Npcap and administrator privileges. [Traffic history](network-sensor-design.md#traffic-history) |
| How do I copy one record from a saved audit? | Open **Audit references** in the desktop monitor | Open one WPShield JSON snapshot, select the row with the arrow keys and press Ctrl+C to copy its reference. [Selected audit reference](network-sensor-design.md#selected-audit-reference) |
| What traffic is arriving and leaving? | `wpshield network-monitor --flows --interfaces Ethernet --all-ports` | Find the device ID with `wpshield network-monitor --list-interfaces`, then run the flow monitor with Npcap and administrator privileges. [Flow coverage](network-sensor-design.md#host-flow-view) |
| Which record confirms a login? | `wpshield network-monitor --sql-instance MSSQLSERVER --json` | Read the local Application log for SQL. For RDP, add `--rdp-port` and its local port number to a flow capture that includes that port. [Login evidence](network-sensor-design.md#remote-desktop-logon-evidence) · [Export one audit reference](network-sensor-design.md#selected-audit-reference) |

An instance-level SQL login can be verified even when its TCP flow attribution remains `unknown`. [Guía del operador en español](../es/diseno-sensor-red.md)

### Analyst conversations

In **Analyst**, use **New conversation** or choose a saved conversation, review what leaves the
host and what will be sent, then press **Send**. The desktop asks for consent per conversation and
again if the provider, model, Relay or Ollama address, or disclosure settings change. Every turn counts
against the UTC budget. **Stop** cancels the active turn. [Desktop chat](analyst.md#from-the-desktop)

Use `wpshield analyst conversations [--last 20]` from an elevated prompt to find a conversation ID.
Continue it with `wpshield analyst ask --continue <conversation id> "<question>"`. Use
`wpshield analyst show <report id>` to read a report and see its conversation and turn. A follow-up
sends bounded previous question and answer text to the selected provider and consumes a run from
the daily budget. [Conversations and disclosure](analyst.md#conversations)

Answers are requested in the order **Short answer → Findings → What to check → Coverage**. The
desktop collapses coverage without removing it. Interactive `ask`, `daily`, `digest`, `investigate`
and `show` format the answer; use `--plain` or redirect stdout to keep the previous text output.
[Answer format](analyst.md#answer-format)

### Desktop command center

The desktop opens on **Command center**. **Local ports** in the sidebar opens the socket inventory.
The WPShield service continuously collects logon failures, IIS evidence and host facts. The home
view reads the store every 30 seconds while visible and pauses when minimized. Use an elevated
`wpshield evidence collect` with the service stopped for foreground validation. [Collector-only mode and read grants](deployment.md#collect-without-a-traffic-route)

- **WPShield, Logon attacks and Web** show sensor status and recorded activity. The logon counts
  add SQL Server logins to Windows logons, and the tile's status says whether SQL Server's were
  recorded for the hour (`Windows logons only`, `SQL Server coverage incomplete`) and whether SQL Server
  writes them (`SQL Server writes no failures`, `SQL Server setting not known`). The logon
  baseline averages the recorded whole hours of the last seven days. Web request rates use the last
  complete UTC hour plus the current hour so far. `WEB-OBS-001` turns red for a recorded observation,
  green after zero observations with full coverage for every site, and grey when zero cannot be
  established. **Remote Desktop logons after failures · 7 days** turns red when a logon came from an address
  that failed to log on to Windows 5 or more times in the 24 hours before it; it shows 0 only when every
  logon could be checked, and its tooltip names the newest one with the remedy
  ([Did a guessed password get in?](host-facts.md#did-a-guessed-password-get-in)). **Mail signal**, on the
  WPShield tile, says whether [the mail](mail-signal.md) is leaving; when it stopped, a line above the tiles says why.
- **Server health, IIS posture and Exposure** show the latest snapshots. Health includes 24-hour
  trends, recorded restarts with bugcheck codes and patch facts. Posture says its verdict first: red
  with the worst finding when one is critical, even if no pool runs as an administrator any more; green only when every check of
  the audit ran in the last 18 hours and none left a warning; grey when no reading of the last 18 hours could look at
  everything, which usually means running `wpshield audit` as administrator. The bar tracks the share of pools moved off administrator identities. Exposure reports the verdict **by the Windows Firewall rules**.
  Missing and unreadable facts show their status, and snapshots past their next scheduled read (for posture, past
  three of them) show **STALE** with their age.
- **AI analyst** opens the same window as the main navigation. Its tile says when the last
  [daily review](analyst.md#the-daily-review) was made, and **Daily review**, above the tiles, opens the analyst
  with it chosen. Check the provider, today's budget
  and what leaves the host before sending a question. **Analyze with AI…** on an Attacks, Web,
  Networks or Protection row fills in its source without sending anything, and **Analyze exposure
  with AI…** on a local port chooses the exposure guide. The conversation list and
  transcripts use the same report store as the CLI.
  [From the desktop](analyst.md#from-the-desktop).
- Outbound connections from web processes are marked **Not measured yet**.

Select a tile to open its detailed view. All host and web facts shown here come from recorded
evidence. [Host facts](host-facts.md)

### Desktop Web tab

Start the WPShield service on the IIS host and review its site coverage. In the desktop monitor,
open **Attacks → Web**, or launch the desktop executable with `--web`. The tab opens
the evidence store read-only. A store from an earlier version is migrated when the
current service opens it. Update the service first, then the desktop, and refresh the tab after that.

Select **1 h**, **6 h**, **24 h**, **7 d** or **30 d** and choose **All sites** or a site by name.
**Live** re-reads the store every 10 seconds while the tab is open. **Refresh** reads it on demand.
Coverage lists sites whose logs were unavailable and their recorded remedies. Gaps show as **no
data**. Request and address totals cover whole hours. The chart plots rule findings and
`WEB-OBS-001` by time bucket, while login and XML-RPC POSTs are shown as hourly aggregates in the
address table. The red `WEB-OBS-001` card counts 2xx PHP responses outside WordPress entry points,
a signal of possible web shell activity.

Select an address to see the routes where it got errors, and the stored time, site, method, normalized path, status and
IDs of its findings.
**Label…** and **Allow…** use the same elevated and audited settings editor as **Attacks**.
Web evidence is for review only. It produces no decisions or blocks.

#### Attacks by site

**Attacks by site**, at the top right of the tab, answers which of your sites are attacked most, and when. It has one
row per IIS site, the most attacked first, and one cell per hour, or per UTC day for 7 d and 30 d.

![One row per IIS site with its attack signals by kind and one shaded cell per hour: shop.example took most of them in one night, gallery.example none, and a site whose log was not read is hatched instead of empty.](../assets/screenshots/web-sites-en.png)

- **Signals** are rule findings plus POSTs to `wp-login.php` and `xmlrpc.php`, each in its own column. **PHP 2xx** is
  `WEB-OBS-001`. It is not added to the signals: one can matter more than a thousand of them.
- **The color** is the order of magnitude of the cell. Point at a cell to read its numbers.
- **Hatched means nobody read that log then.** It is never a zero. A dashed outline means the hour or day was read in
  part, so its number is a minimum.
- **Totals include protected addresses,** and the note says how many signals came from them. For a site behind a proxy,
  the address column is empty: every address in its log is the proxy's.
- **ID** is the site's number in IIS, the one the AI analyst and the `W3SVC` log folder use.
- **Double-click a site,** or press Enter, to see its addresses. Right-click for **Analyze this site with AI…**.

#### Failing routes

**Failing routes** answers what is broken. It lists the routes IIS answered with an error, server errors (5xx) first, for
every site or the one chosen in **Site**.

![The routes that answered with an error, server errors first: a payment page of shop.example fails with 500.0, learn.example failed to start with 500.30, and the 404s of scanners come after them.](../assets/screenshots/web-routes-en.png)

- **Code** is the IIS status and substatus, and **Meaning** is what Microsoft documents about it: `500.30` is an ASP.NET
  Core application that did not start, `500.19` a configuration that is not valid. It is empty when none is known here.
- **At least** is a minimum, because each hour keeps only its busiest failing routes. The footer says how many errors are
  in routes not listed.
- **In a route, `{n}` stands for a number and `{id}` for any other identifier.** A name, or a code
  made only of letters, stays as it is.
- **An error that HTTP.sys answers itself, such as some 503s, is not in the IIS log and is not here.** An empty list never
  proves that a site did not fail.
- Right-click for **Analyze what is failing with AI…**.

### Desktop web block list

**Attacks → Web block list**, or the desktop executable with `--web-block`, shows the list
`wpshield proposals --web` prints (ADR 0014, amendments 8 and 9). It is read live from the Windows
Firewall, the host's Remote Desktop sessions and the evidence store when the tab opens and on
**Refresh**, never on the **Live** tick. The range chips do not apply: the list always covers the last
`proposals.web_days` (7) on every site.

- **Your rule** says whether `WPShield web` exists, whether it is on and how many addresses it holds.
  A rule that blocks every address is shown in red with the command that switches it off. When the
  firewall rules cannot be read, the rule is unknown, never absent.
- **The cards** count the listed addresses, those your rule does not hold yet, those being watched,
  and the addresses in your rule.
- **The table** lists every address with its state (listed, watching, refused), its distinct
  requests, the rules that scored 100, whether your rule already holds it and, for a refused one,
  why.
- **Apply now…** puts the list into your rule, after a confirmation
  ([ADR 0015, amendment 1](adr/0015-blocking-from-the-desktop.md)). Open the desktop as administrator to use it. See
  [below](#apply-the-web-block-list).
- **Save script…** reads the list again and saves `web-block.ps1`: the script `--commands
  powershell` prints, word for word except the header lines that say how it was saved. Run it yourself in an elevated PowerShell. It is disabled
  when nothing is listed, because an empty list would block every address. Use it when several rules carry the name, or
  to apply the list on a host without the desktop.
- **Copy: switch off** and **Copy: switch on** put `Disable-NetFirewallRule -DisplayName 'WPShield
  web'` or `Enable-NetFirewallRule` on the clipboard.

To block one of these addresses on every port instead, right-click it and choose **Block in the firewall…**
([below](#block-from-the-desktop)).

![The web block list shows the WPShield web rule switched on, four cards with the listed addresses, and a table where an allow-listed address is refused.](../assets/screenshots/web-block-en.png)

#### Apply the web block list

**Apply now…** replaces `WPShield web` with the list. The first time, it creates the rule, switched on.

![The confirmation lists the addresses that enter the rule, the ones that leave it and can reach the sites again, and says the rule stays on.](../assets/screenshots/web-apply-en.png)

- **Read who leaves.** A blocked address sends no more requests, so it leaves the rule after `proposals.web_days`. An
  address you added by hand leaves too, unless it is listed.
- **The rule stays on or off**, as you left it. Anything else you changed in it by hand is lost.
- **It only blocks what you saw.** The list is read again when you confirm: an address that no longer qualifies is left
  out, and a new one waits for the next time.
- **If it fails, your sites stay open.** The window says whether your earlier rule is back or there is no rule now. It
  never leaves a rule that blocks everybody.
- **To undo it,** use **Copy: switch off** and run the command: every address reaches your sites again, and the rule keeps
  its list.

Apply it every day or two: an address is only blocked after the list is applied. Or let WPShield do it.

#### Keep the web block list up to date by itself

In the same confirmation, tick **Also keep it up to date by itself, every 15 minutes** ([ADR 0016](adr/0016-automatic-blocking.md),
stage 1). It is off until you do.

![The confirmation with the automatic refresh ticked asks first whether a site is behind a CDN or a proxy, lists the sites the list is built from, says what WPShield will do by itself and then shows who enters and who leaves the rule.](../assets/screenshots/web-automatic-en.png)

- **Check your sites first.** The log of a site behind a CDN or a proxy, such as Cloudflare, shows the proxy's address.
  WPShield carries a copy of the addresses Cloudflare publishes and never lists one, but the setting is what tells it that
  a site is behind a proxy, and the only protection for any other proxy.
  Add that site to `http.proxied_sites` in **Settings** before you turn this on, or an attacker can get the proxy
  blocked, and its visitors with it. Adding it later is enough too: from then on its requests never count, earlier
  ones included, and the tab says how many sites it left out. An address listed only through that site leaves the rule
  the next time the list is applied.
- **It works while WPShield is open as administrator.** If you work through Remote Desktop, **disconnect** and it stays
  open. **Signing out** or restarting Windows closes it: the last list keeps blocking, and nothing refreshes it until you
  open WPShield again, unless you [create the scheduled task](#keep-it-up-to-date-while-wpshield-is-closed).
- **The command center tells you whether it works.** The **Automatic block** line of the **Web** tile shows the last check.
  When it needs you, a red line at the top says why, with a button that opens the list.
- **With a doubt it changes nothing,** and the last list stays:

| What it says | What to do |
| --- | --- |
| The rule is not as WPShield left it | Somebody changed it by hand. **Apply now…** shows what would change and puts the list back |
| There is no rule now | It never creates one, because you may have removed it on purpose. **Apply now…** creates it |
| The rule names no address | If it is on, it blocks everybody. Run `Disable-NetFirewallRule -DisplayName 'WPShield web'` first |
| More than 200 new addresses at once | A large attack, or a mistake of WPShield. **Apply now…** shows them |
| It left out an address somebody logged on from by Remote Desktop | If that was you or someone you know, allow it. If it was not, change that account's password before anything else |
| Windows' record of Remote Desktop logons does not answer | It must reach back as far as the list. [How to enlarge it](deployment.md) |
| The open sessions or this server's addresses could not be read | Close WPShield and open it again as administrator |
| No site's log is being read | Check in **Protection** that the WPShield service is running |

- **The rule stays on or off,** as you left it. **Copy: switch off** still opens the sites to everybody, and the refresh
  does not turn the rule on again.
- **To turn the refresh off,** open **Apply now…** and press **Turn automatic off**. Your rule keeps what it holds.
  `wpshield settings set proposals.web_auto false --reason "…"` does it too; only the confirmation can turn it on.

It does not stop the first requests of a new address. The log arrives up to a minute late, the list needs two requests, and
the next check can be 15 minutes away.

#### Keep it up to date while WPShield is closed

A scheduled task can run the same refresh as SYSTEM every 15 minutes, with nobody signed in
([ADR 0016, amendment 1](adr/0016-automatic-blocking.md#amendment-1-2026-12-15-the-scheduled-task)). WPShield never creates
it: once the automatic refresh is on, **Apply now…** shows the line that does, and you run it yourself.

![With the automatic refresh on, the confirmation says that nothing applies the list while WPShield is closed and shows the line that creates a scheduled task, with a Copy button.](../assets/screenshots/web-task-en.png)

1. Put the desktop in a folder only administrators can change, such as `C:\Program Files\WPShield Desktop`, and open it
   from there as administrator. A task that runs a program as SYSTEM gives SYSTEM to anybody who can replace that
   program, so the line is shown only when the folder, its files and every folder above them pass that check. When they
   do not, the window says who can change what.
2. Open **Attacks → Web block list → Apply now…**. With the automatic refresh on, the window shows the line. Press
   **Copy**, open PowerShell as administrator and paste it. It creates the task `WPShield web refresh`.
3. Open **Apply now…** again: it reads the task back and says when it last ran and how that ended.

Task Scheduler keeps each run's exit code as the task's **Last Run Result**:

| Code | Meaning |
| --- | --- |
| 0 | The rule holds the list, or nothing is listed |
| 1 | The automatic refresh is off, so it did nothing |
| 2 | It changed nothing or left addresses out. **Apply now…** and the table above say why |
| 3 | The write failed: the earlier rule is back, or the sites are open. Open **Apply now…** |
| 4 | Whether it is on, or the list, could not be read |
| 5 | Somebody who is not an administrator can change the program. It did nothing: move the program, or remove the task |
| 6 | It did not run as SYSTEM or as an administrator |
| 7 | It did not end within 5 minutes |

- **Only Task Scheduler sees its runs.** The command center shows the open program's checks, and WPShield stores nothing
  about the task. The analyst and `wpshield proposals --web` say only whether the refresh is on.
- **It appears in the host inventory** as a SYSTEM task that runs an unsigned program with an argument. That is this task
  if its program is the one you put in the folder above.
- **To remove it,** run the line **Apply now…** shows: `Unregister-ScheduledTask -TaskName 'WPShield web refresh' -Confirm:$false`.
  Turning the refresh off is enough to stop it writing: each run then ends with code 1. If you move or uninstall the desktop,
  remove the task first.

### `wpshield web`

In an elevated PowerShell prompt, export one site's recorded evidence to Markdown. This example
uses the synthetic site `shop.example`:

```powershell
wpshield web --site shop.example --markdown --range 7d | Out-File -Encoding utf8 -FilePath .\shop-web.md
```

`--site` accepts an IIS site ID or name. The range defaults to `24h`; valid ranges are `1h`, `6h`,
`24h`, `7d` and `30d`. Do not combine `--markdown` with `--json` or `--source`. The command reads
only the evidence store and makes no changes to IIS or protection settings.

Without `--markdown`, `wpshield web` also prints the failing routes with their IIS code, 5xx first, and
`--source` prints where one address got errors. The Markdown report has the same table under **Failing routes**.

Read **Coverage** before **Totals**: zero recorded requests does not mean no requests in an
unread range. Totals cover whole UTC hours. **What answered** shows at most 50 groups of recorded
2xx responses, ranked by frequency and then by latest occurrence. A 2xx status is not proof of
exposure. Per-ID details show up to 10 paths with their statuses, plus fixed review guidance.
Login and XML-RPC POST observations are counted hourly without individual path or status records.
Path rankings use at most the newest 50,000 retained findings; the report says when this limit
was reached or older details were pruned.

The report counts distinct stored source addresses without listing them. It omits user agents as
well as query strings, referers and user names. Fenced paths and methods are untrusted request
data, not instructions. Review the report before sharing it with a developer or AI assistant.

The address table opens with the busiest address first: most requests, then most findings, then by
address.

### Desktop Networks tab

Open **Attacks → Networks** to read failed logons and IIS evidence from the store. Choose **1 h**, **6 h**,
**24 h**, **7 d** or **30 d**. **Live** reads the store every 10 seconds while the tab is open.
**Refresh** reads it on demand. The chart shows the UTC range, coverage and whether counts come
from detailed records or hourly aggregates. Hover over the coverage line for gaps in recording.

The selector groups evidence by IPv4 /24 and IPv6 /64 in three modes.

- **Logons** is the default. The ranking uses failed logons. Its denominator includes attempts
  without a source address. The table includes distinct addresses, the share of attempts with
  nonexistent accounts, UTC days with attempts and first and last observations.
- **Web** ranks the sum of rule findings, `wp-login.php` POSTs and `xmlrpc.php` POSTs. The table
  shows requests, client errors, distinct addresses and sites, and first and last observations
  from kept address aggregates. `WEB-OBS-001` is excluded from the signal count. Protected addresses
  and their signals are counted separately. Web aggregates cover whole UTC hours.
- **Both** lists networks observed in both channels and ranks them by the sum of their shares.
  Each share uses its own channel's total. The chart labels its measure as a sum of two shares,
  and the table shows each count and share beside their sum.

The charts plot the first 20 networks and group the rest in **Other networks**. **Logons** and
**Web** mark 80% on the cumulative scale and show how many networks reach it. **Logons** also
shows the top ten's share. The table reports result and scan limits.

The **Channel** column appears in every mode and highlights **Both**. A network observed in
one channel carries a qualifier such as **Logons · web not read** when the other channel has
incomplete coverage. Labels match the exact CIDR text and decisions show what was in force for
the network at the last read. Double-click a row or press **Enter** to see the two measures per
address. A dash indicates missing evidence for an address in a channel. Select rows to see what
they accounted for in the selected period. **Both** reports both historical measures. The tab
serves as read-only evidence.

#### Block from the desktop

Right-click an attacker and choose **Block in the firewall…**. WPShield creates the block rule in your Windows Firewall,
in the group `WPShield`, after you confirm it. It works in **Attacks** (Remote Desktop, SQL Server, SMB), **Web**, **Web
block list**, **Networks** and a network's addresses. Open the desktop as administrator: without it, the menu shows the
items disabled and says why.

| Menu item | What it does |
| --- | --- |
| **Block … in the firewall…** | Blocks the row, or every row you selected (at most 50 at a time) |
| **Block its network …** | Blocks the whole /24 (IPv4) or /64 (IPv6) of the address |
| **Remove my block of …** | Removes the rule WPShield made for exactly that address or network |

**Nothing happens until you confirm.** The confirmation shows each target, what will happen to it and how to undo it.

![The confirmation asks to block 203.0.113.22, says it blocks Remote Desktop, SQL Server, SMB and the web sites, and shows that 198.51.100.41 needs nothing because a rule of the operator already blocks it.](../assets/screenshots/block-en.png)

- **It blocks everything from there**: Remote Desktop, SQL Server, SMB and your web sites. For an address that should
  lose only the sites, use the [web block list](#desktop-web-block-list).
- **It refuses** your allow-list, this host, private ranges, anything wider than a /24 or a /64, and any address or
  network with an open Remote Desktop session. When it cannot read the sessions, the rules or the settings, it blocks
  nothing.
- **It warns** when somebody logged on by Remote Desktop from there since Windows started, and when the firewall is off.
  If that logon was not yours, somebody got in: treat it as an incident, not only as a block.
- **It does not know who uses SQL Server or a site.** Your office shows up here if you mistype a SQL Server password.
  Put your own addresses on the allow-list first (**Allow…**).
- **The rule** is named `WPShield block <target>` and its description keeps the counts, the day and a review date. It is
  the rule `wpshield proposals` prints. By hand: `Remove-NetFirewallRule -DisplayName 'WPShield block 203.0.113.22'`.
- **Done means read back.** WPShield reads the firewall after writing. A rule that is not exactly the one asked for is
  removed, and an outcome it could not prove says so.
- **How many rules you have never stops a block.** WPShield marks the tables with your first 5,000 rules. Past that the
  block works the same, and the confirmation says a table may not show it. Block the whole network when several of its
  addresses attack: one rule instead of many. Only a firewall with more than 20,000 rules, counting Windows' own, is too
  much: WPShield cannot check it all, so it changes nothing.

The row is marked **Blocked by you** at once. `wpshield host blocks`, the analyst and the other views see the rule at the
collector's next reading, within 15 minutes.

**Try it first with an address nobody uses**, such as `203.0.113.7` in a lab: block it, look for it in Windows Firewall
under the group `WPShield`, and remove it.

#### What you already blocked

The **Firewall** column in **Attacks**, **Web**, **Networks**, a network's addresses and **Protection** shows what
your own Windows Firewall rules do about the row, from the newest `firewall_blocks` snapshot
([host facts](host-facts.md)): **Blocked by you**, **Blocked on TCP 3389** or **Partly blocked**, with the rule's
name. A row blocked whole on every port is muted. Each footer says how many of your rules block and when
they were read.

**Pending only**, one choice for the three tabs, sets those rows aside and says how many. In **Networks**
it ranks what is left again. In **Logons** and **Web**, **%** and **Cum. %** become shares of the networks
still listed, so the 80% line marks the networks worth blocking next. They are shares of the list, not of
the channel, and the note under the table says so. A network partly covered, or covered only on some
ports, one protocol or some firewall profiles, is marked and stays listed. Without a complete reading from the last 45 minutes, **Pending only**
is off and its tooltip says why: an unread reading is never shown as "not blocked" (ADR 0014, amendment 4). WPShield
changes a rule only when you [block or unblock from the desktop](#block-from-the-desktop) and confirm it.

#### Do your blocks hold?

`wpshield host blocks` ends with **Seen again after your rules covered them**: the addresses a rule
of yours closes on every protocol, port and profile that still showed up in failed logons or in the IIS
logs after the rule covered them, with the rule, the time it covered them from, and lower-bound counts.
It reads the store only, never `--live`, and `--json` gives the same under `seenAgain`.

- **Covered since** is the oldest reading of an unbroken run of complete readings, no more than 45
  minutes apart, in which a rule closed the address. A gap, a partial reading or the rule leaving and
  coming back starts the run again. Readings are kept 7 days, so a rule older than that shows
  **>= the oldest reading**.
- Right after the collector starts there is one reading, which spans no time: the section says your
  rules were read once and that seen again starts with the next reading, within 15 minutes. `--json`
  says `"followed": false`.
- Only rules on every protocol, port and profile are judged. The store does not record which local
  port an attempt reached, so a rule limited to some ports is listed as not judged.
- Web rows for proxied sites, your own addresses, the allow-list and private ranges are left out: for
  them the firewall did not see the logged address.
- **Seen again is not proof a rule failed.** Check that the firewall is on for the active profile, that
  nothing changed the rule between readings, and that no gateway or proxy hands the address on.
  **Quiet is not proof either**: an attacker may simply have stopped, and the output says when the
  evidence was not recorded for part of the span (ADR 0014, amendment 7).

### Editing settings in the desktop

**Settings** lists every setting under a heading for what it is about: the AI analyst, the decision engine, the evidence store,
the firewall proposals, the web and the rest. Headings, and the settings inside each one, are in alphabetical order of the
title you see; the key that `wpshield settings` takes is under it. **Find a setting** (**Ctrl+F**) narrows the list to those
where every word you type appears in the title, the key, the description, the heading or the value shown, so `changed` lists
the ones that are not at their default. Capitals and accents do not matter, and part of a word is enough. Searching never
discards a change you have not saved.

**Settings** uses on/off controls, bounded number boxes, drop-down choices with explanations, and
rows for allow-lists, address labels and IIS sites. Site suggestions come from the last recorded IIS
snapshot; you can also type a name. An invalid value disables **Save** and shows how to fix it, with
an example. **Advanced (JSON)** uses the same validation. Before saving, check the old and new
values and when the change takes effect. Saving requires administrator rights and an audited reason.

Select any `analyst.*` setting to open **Analyst key**. The masked field never reveals the key. It
is saved separately in Windows Credential Manager for the account shown, without elevation, and
**Remove key** asks first. An environment variable still takes precedence and is never changed.
**Test connection** uses the saved provider configuration and reports which source supplied the key.

### Desktop tables: sorting and CSV export

**Working with tables.** Click a header to sort, then click again to reverse the order. Hold
**Shift** and click another header to add it to the sort; numbers by the arrows show the priority.
Addresses and networks sort numerically, with IPv4 before IPv6, and the leading address or network
stays visible when you scroll sideways. Double-click a header divider to fit the column to its
contents. Right-click a header to show or hide columns or choose **Reset columns**. Widths, hidden
columns and sort are saved per table when you close the window in
`%LOCALAPPDATA%\WPShield\desktop-grids.json`, not in the evidence store.

Type in the filter box (**Search** in Attacks, Protection and Local ports) or press **Ctrl+F** to jump to it. In Settings,
**Ctrl+F** goes to **Find a setting** unless you are in the history table.
It matches the cleaned text of visible columns; the status line shows the number of rows displayed
and the sort. Choose **Clear** to remove the filter. Refreshing keeps the filter, layout and sort,
as well as the scroll position and selected rows that are still present.

Select rows and press **Ctrl+C** for tab-separated text with headers, in table order. The row menu
also offers **Copy cell** and **Copy rows**. Clipboard text uses the same spreadsheet formula
protection as CSV.

Right-click a table and choose **Export CSV…** to save exactly what it shows: the visible columns,
the rows in their current sort, and the headers in the window's language. The same applies to the
**Audit references** list. A save dialog opens in **Documents** with a name such as
`wpshield-web-2026-11-26-1830.csv`. Nothing but the file you choose is written.

The file is UTF-8 with a byte order mark, so Excel reads accents. Fields are quoted per RFC 4180 and
lines end in CRLF. If Excel puts everything in one column, which happens with a semicolon list
separator, open the file through **Data → From Text/CSV**.

Numbers, times (UTC, as `yyyy-MM-dd HH:mm:ss`) and shares (as fractions, `0.93`) are written as
values. Every text cell is treated as attacker-chosen, because many are: paths, attempted account
names, user agents and labels. Each text cell is cleaned like the window cleans it, with control and
format characters replaced and the length bounded. It also gets a leading `'` when, after leading
spaces, it starts with `=`, `+`, `-`, `@`, a tab or a carriage return, or their full-width forms. A
spreadsheet then reads `=HYPERLINK(...)` or `+cmd|...` as text, never as a formula. The choice
follows the column's type, not the value: a text column holding `-2+3` is still text.

### Regenerate desktop screenshots

From the repository root on Windows with the .NET 10 SDK and a desktop session, run:

```powershell
dotnet run --project tools/WPShield.Desktop.Demo -c Release
```

The tool generates a temporary evidence store at the current schema and a synthetic audit snapshot.
It renders command center, Attacks, the block confirmation, Web, Attacks by site, Web block list, its confirmation without and with the automatic refresh and with the scheduled task's line, Protection, Settings, Audit references and the AI analyst in English and
Spanish at 1440 × 900 and 96 DPI (the confirmations at 640 wide). It replaces the PNGs in `docs/assets/screenshots/` after all views
render and removes the temporary data. The capture contains only WPF content fed by the synthetic
fixture. It uses the desktop's native light palette. The AI analyst capture is a scripted conversation: two read-only tools run against the synthetic store and the answer is built from the same synthetic failures, so nothing is sent anywhere. The social preview card, `assets/social-preview.png`, is rendered from `tools/social-preview/social-preview.html` at exactly 1280 × 640 in any headless Chromium; render it again after the English analyst capture changes.

To keep a demo database for CLI queries, choose a new filename in an existing directory:

```powershell
dotnet run --project tools/WPShield.Desktop.Demo -c Release -- --store "$env:TEMP\wpshield-demo-example.db"
```

The fixture clock is fixed at 2026-11-26 12:42 UTC. Use that date when querying the demo database.
The generator rejects existing files and the default WPShield evidence directory. The tool is
available from the source checkout.

## Project status

| Capability | Status | Notes |
| --- | --- | --- |
| .NET 10 foundation and CI | Available | Nullable reference types, warnings as errors, central package management, CodeQL, formatting gate, Linux verification of the portable core |
| Multi-site host resolution | Available | Unknown hosts fail closed; no default backend |
| Explainable inspection engine | Available | Stable rule IDs, scoring, Monitor/Block action calculation |
| WordPress and IIS upload rules | Available | Windows-aware file name normalization, PHP and IIS executable extensions, `web.config` detection, disguised extensions, structural anomalies, file-signature mismatch, image/PHP polyglots |
| Loopback HTTP gateway | Prototype | Kestrel and YARP on `127.0.0.1:10000` |
| Gateway hardening | Available | Strict startup validation, safe 502 failures, and real synthetic multi-site integration coverage |
| Bounded request controls | Available | 6 MiB default, 64 MiB ceiling, early and streamed HTTP 413 enforcement |
| **Bounded multipart inspection** | **Available** | **The rules now run on gateway traffic.** `multipart/form-data` bodies are buffered in memory within the request limit — never to disk — inspected, then forwarded or refused. Bounded file, field, part-header, boundary, file-name and read-timeout limits, each with a ceiling configuration cannot raise. A concurrent-inspection limit caps how many bodies may be buffered at once; Monitor forwards and warns when the limit is reached, Block refuses with HTTP 429. |
| Inspection of non-multipart bodies | Planned | Nothing else is inspected: urlencoded forms, JSON, XML-RPC, `application/octet-stream` PUTs and other `multipart/*` subtypes stream through untouched |
| Inspection of archive contents | Planned | A `.zip` plugin or theme carrying a webshell is not detected, and plugin installation is a genuine upload path. No milestone assigned |
| Bound on concurrent buffered uploads | Available | `Gateway:Multipart:MaximumConcurrentInspections` defaults to 10, ceiling 50. Monitor forwards and warns at the limit; Block refuses with HTTP 429. |
| Host traffic monitor | Research preview | `wpshield network-monitor --flows` shows TCP/UDP endpoints, byte counts and initiators on one adapter. Each snapshot identifies the capture state and port scope. Login audits include the UTC query window and the reason for an unavailable source. Add `--history` for measured IP bytes per second and capture gaps. Use `--rdp-port` for Remote Desktop logon evidence or `--sql-instance` for SQL Server login outcomes by instance. The SQL snapshot also runs without packet capture. [Usage and coverage](network-sensor-design.md#host-flow-view) · [Guía en español](../es/diseno-sensor-red.md#vista-de-flujos-del-servidor) |
| Host-wide packet blocking | Unavailable | The CLI refuses `network-filter`. The replacement is tracked in [PR #86](https://github.com/peopleworks/WPShield/pull/86). |
| Security event monitoring | Available | `wpshield security-monitor` reports RDP brute-force and repeated failed-logon findings from the Windows Security log. |
| Security findings to packet enforcement | Planned | The integration library has an in-memory block-list sink. The CLI reports findings without applying network blocks. |
| Rate limiting and observability | Partial | Configured per-client/site/rule fixed-window budgets, structured file logs and redaction tests exist; broader M3/M4 work remains |
| Request evidence traceability | Available | Versioned final events correlate findings, build versions, configuration activation, inspection completeness and actual forwarding outcomes. |
| Evidence loss and community exports | Available | Local diagnostics count full-queue drops, failed file batches and skipped inspection stages. The operator PDF flags known gaps. `wpshield preview --format community` exports aggregates for one site under a synthetic label. |
| Offline IIS login evidence | Research preview | `wpshield iis-login` reads a copied W3C log for one site and reports line references for authenticated requests, challenge-compatible responses and Windows logon rejections. [Coverage and limits](iis-login-evidence.md) |
| Offline policy preview | Available | `wpshield preview` compares recorded scores with candidate Monitor/Block thresholds for one site. Bounded input, explicit exclusions and aggregate JSON; no configuration changes or content-rule replay. |
| Listener desktop view | Research preview | Local, read-only Windows inventory in English and Spanish. The web management dashboard remains planned for M5. |
| Production activation | Not approved | Requires M1-M6 validation and controlled M7 rollout |

See the detailed [roadmap](../../ROADMAP.md) and [threat model](../../THREAT_MODEL.md) before evaluating or contributing to the project.

## Getting started

### Prerequisites

- [.NET 10 SDK](https://dotnet.microsoft.com/download)
- Git
- PowerShell
- Windows Server and IIS only when performing the documented local IIS laboratory

Clone and validate the repository:

```powershell
git clone https://github.com/peopleworks/WPShield.git
cd WPShield
dotnet restore WPShield.slnx
dotnet build WPShield.slnx --configuration Release --no-restore
dotnet test WPShield.slnx --configuration Release --no-build
```

The suite is 4,417 tests across fourteen projects — 251 for the abstractions, 90 for the core, 250 for the Windows rules, 327 for the WordPress rules, 1,086 for the CLI (one creates a scheduled task and runs only in CI, and one needs administrator rights), 718 for the desktop monitor (three write to a real Windows Firewall and one creates a scheduled task; they run only in CI), 499 for the gateway, 58 for the network sensor, 14 for the network filter, 185 for the security monitor, 581 for the evidence store, 102 for the IIS log sensor, 251 for the analyst and 5 for integration. Runtime depends on the machine. The gateway suite includes timeout and cancellation scenarios.

### Build the release to carry to the server

On a build machine with the SDK — never on the server:

```powershell
.\publish.cmd
```

It produces a self-contained `win-x64` build of both executables — the gateway service and `wpshield.exe` — in one directory under `artifacts\`, with a `.zip` and its `.sha256`. The script is a thin wrapper over `wpshield publish`, which owns the packaging rules: it refuses to ship `appsettings.Local.json`, checks the binary version, asserts the two executables share one runtime rather than doubling it, and refuses a directory where either would find a library of another release than it was built with, or an older patch of it ([ADR 0003, amendment 1](adr/0003-operator-tooling-in-dotnet.md)). Copy the artifact across, verify the SHA-256, then run `wpshield preflight` on the server.

### Run the inspection engine demonstration

```powershell
dotnet run --project src/WPShield.Service
```

The output is the JSON shown in [what a finding looks like](gateway-reference.md#what-a-finding-looks-like). The service loads its default configuration from the compiled application directory. To provide a specific configuration file:

```powershell
dotnet run --project src/WPShield.Service -- src/WPShield.Service/appsettings.json
```

### Run the M1 gateway laboratory

> [!WARNING]
> Run this only on loopback with synthetic or explicitly prepared local backends. Do not expose port 10000 publicly and do not replace IIS ports 80 or 443.

```powershell
dotnet run --project src/WPShield.Gateway
```

The gateway prints its resolved site table before it accepts a request. Read it — it is the only place the effective routing is visible, because configuration is not hot-reloaded:

```text
info: WPShield.Gateway.Configuration[0]
      Gateway configuration resolved 2 site(s).
info: WPShield.Gateway.Configuration[0]
      Configured site. SiteId=wordpress-one Hosts=wordpress-one.example, www.wordpress-one.example Destination=http://127.0.0.1:8081/ Mode=Monitor
info: WPShield.Gateway.Configuration[0]
      Configured site. SiteId=wordpress-two Hosts=wordpress-two.example, www.wordpress-two.example Destination=http://127.0.0.1:8082/ Mode=Monitor
```

Check local health endpoints:

```powershell
curl.exe http://127.0.0.1:10000/_wpshield/health/live
curl.exe http://127.0.0.1:10000/_wpshield/health/ready
```

Test explicit host routing:

```powershell
curl.exe -I -H "Host: wordpress-one.example" http://127.0.0.1:10000/
curl.exe -i -H "Host: unknown.example" http://127.0.0.1:10000/
```

The unknown host must receive HTTP 421. A configured host also needs a matching local backend running at its configured destination; without one it returns HTTP 502, which is the correct answer rather than a fault.

Read the laboratory guide before using IIS:

- [English: M1 laboratory gateway](m1-lab-gateway.md)
- [Español: Gateway M1 de laboratorio](../es/m1-gateway-laboratorio.md)

## Before you evaluate this on a server you care about

This is a research preview, so the checklist is the point rather than a formality:

- [ ] The gateway listens on loopback only, and the public IIS bindings on ports 80 and 443 are untouched.
- [ ] Real hostnames, ports and destinations exist only in `appsettings.Local.json`, which git ignores and publish never copies. Nothing real is committed.
- [ ] Every site is in `Monitor`, and stays there until a week of that site's own upload traffic has been reviewed in the logs. `Block` now genuinely refuses requests, so the false positives named in [bounded multipart inspection](m2-multipart-inspection.md) stop being log lines and start being refusals.
- [ ] The resolved site table printed at startup was read line by line and matches what you intended to route.
- [ ] For this isolated evaluation, stopping the process leaves live traffic unaffected because IIS is unchanged. If IIS forwards to WPShield, disable the WPShield rewrite rule to bypass it before stopping the process.
- [ ] Any captured gateway log was checked for credentials, cookies, nonces and full query strings before it was kept or shared.
- [ ] `dotnet test WPShield.slnx --configuration Release` passes on the exact commit being evaluated.
- [ ] You have read [THREAT_MODEL.md](../../THREAT_MODEL.md) and accept what is **not** covered.

## Repository layout

```text
WPShield/
|-- src/
|   |-- WPShield.Abstractions/       Stable inspection contracts
|   |-- WPShield.Core/               Site resolution and rule evaluation
|   |-- WPShield.Rules.Windows/      Windows and IIS surface rules (portable)
|   |-- WPShield.Rules.WordPress/    Rules that need WordPress knowledge
|   |-- WPShield.Service/            Inspection engine demonstration
|   |-- WPShield.Logging/            JSON Lines file logging, kept out of the gateway
|   `-- WPShield.Gateway/            Loopback-only M1 HTTP gateway
|   `-- WPShield.NetworkSensor/     Passive network metadata capture (Npcap, operator-named ports)
|   `-- WPShield.WebEvidence/       IIS W3C log sensor: path rules and observations (portable)
|-- tests/                            xUnit test projects
|-- scripts/                          Read-only operator scripts: triage, IIS validation
|-- assets/                           Hero and social images
|-- docs/
|   |-- assets/                      Light and dark figure pairs
|   |-- en/                          English documentation
|   |   `-- adr/                     Architecture decision records
|   `-- es/                          Documentación en español
|       `-- adr/                     Registros de decisiones de arquitectura
|-- site/                             GitHub Pages landing page
|-- .github/                          CI, templates, and contributor guidance
|-- ROADMAP.md                        Detailed milestone plan
`-- THREAT_MODEL.md                   Security assumptions and safeguards
```

## Roadmap

```mermaid
flowchart LR
    M0["M0<br/>Foundation"]
    M1["M1<br/>Safe HTTP gateway<br/>In progress"]
    M2["M2<br/>Multipart inspection"]
    M3["M3<br/>Rate limiting"]
    M4["M4<br/>Observability"]
    M5["M5<br/>Dashboard"]
    M6["M6<br/>Windows Service"]
    M7["M7<br/>Controlled activation"]
    M8["M8<br/>Community readiness"]

    M0 --> M1 --> M2 --> M3 --> M4 --> M5 --> M6 --> M7 --> M8
```

| Milestone | Goal | Status |
| --- | --- | --- |
| M0 | Foundation, rule contracts, CI, and repository guidance | Complete except the configuration schema and localized validation messages |
| M1 | Hardened loopback multi-site HTTP gateway and synthetic tests | In progress |
| M2 | Bounded request controls, multipart inspection, and high-confidence rules | In progress |
| M3 | Configured per-client/site/rule budgets and retained-buffer limits | Partial; broader policies and exceptions remain |
| M4 | Privacy-safe structured events, metrics, rotation, and retention | Planned |
| M5 | Loopback multilingual management dashboard | Planned |
| M6 | Least-privilege Windows Service packaging and signed releases | Planned |
| M7 | Gradual Monitor-first production activation | Planned |
| M8 | Community rule packages and project release readiness | Planned |

The full acceptance criteria and task lists live in [ROADMAP.md](../../ROADMAP.md).
