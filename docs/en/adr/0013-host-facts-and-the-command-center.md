# ADR 0013 — Host facts and the command center

- **Status:** Accepted (2026-11-25, Pedro Hernández), with the six decisions recorded at the end
- **Deciders:** Pedro Hernández (maintainer)
- **Affects:** the evidence collector, `WPShield.Evidence`, `wpshield` (a new `host` verb, and
  `audit`), the MCP server and the analyst, the desktop

## Context

WPShield's evidence answers "who is attacking". The maintainer also wants "how is this server
doing", on one screen with gauges: a command center. The incident host keeps showing why:

- **It restarts on its own.** In October 2026 a kernel dump tied four restarts to bugcheck 0x133
  (`DPC_WATCHDOG_VIOLATION`) inside a third-party network filter driver. On 2026-11-25 it restarted
  again while a read-only script ran. Nobody sees this until someone opens Event Viewer.
- **Its posture changes slowly, by hand.** `wpshield audit` found 80 of 81 application pools running
  as the local Administrator. The plan is to move them one at a time. Nothing shows the progress
  ("1 of 80") or a pool that slips back.
- **Its exposure is known only from a one-off script.** SMB, three database engines, VNC and WinRM
  were open to any address in November 2026. That came from a script run once, in a chat.
- **Persistence lives in the inventory.** The triage of 2026-11-01 searched scheduled tasks, services
  and accounts by hand. A task or service that appears between two triages goes unnoticed.

The MCP server and the analyst (ADRs 0008 and 0010) can answer questions about evidence only. Asked
"is this server healthy?", they have nothing to read.

ADR 0011 set the pattern this follows: one source, read once, bounded, and shown the same way on
every surface.

## Decision

**WPShield gets one read-only layer of host facts. The collector reads it on a fixed cadence and
stores bounded snapshots in the evidence store. The CLI, the desktop command center, the MCP server
and the analyst all answer from those snapshots. Nothing in this layer changes the host.**

### 1. The facts

| Fact | What it holds | Source | Elevation |
| --- | --- | --- | --- |
| `host_health` | Uptime and last boot. Unexpected restarts over the last 30 days, each with the bugcheck code when there is one. CPU, memory, and free space per fixed volume, with the volume that holds the IIS logs marked. The size of the evidence store | `GetTickCount64`; System log events 41 (Kernel-Power), 6008 (unexpected shutdown) and 1001 (WER `BugCheck`, which carries the code); `GetSystemTimes`, `GlobalMemoryStatusEx`, `DriveInfo`; file sizes of the store and its WAL | None. The System log is readable by default |
| `iis_sites` | Per site: ID, name, state, bindings (protocol, port, host name, loopback or not), pool, pool identity **type** (`ApplicationPoolIdentity`, a specific user, `LocalSystem`, ...) and whether that identity is a local administrator. Log coverage per site from the web sensor (ADR 0011) | The IIS configuration reader that `audit`, `preflight` and the web sensor already use, read-only; `WebEvidenceQueries.Sites()` | Yes. Without it, the fact is `needs-elevation` |
| `iis_posture` | The latest audit summary: each finding's ID, severity and item count, plus the counts behind the gauges, such as pools with administrator rights out of all pools | The audit checks themselves (`AuditRunner`), run read-only; see section 3 | Yes |
| `listening_ports` | Port, protocol, local address (any, a specific address or loopback), process executable, and an exposure verdict | The TCP and UDP listener tables (`LocalListenerInventory`, which already names the owning processes) and the active firewall policy | Process names and some rules need elevation; anything not read is `unknown` |
| `rdp_sessions` | Current sessions (ID, state, user, logon time) and the RDP logons and reconnections of the last 7 days, each with its source address | `WTSEnumerateSessions` for state; LocalSessionManager events 21 and 25 for addresses (as in `OwnConnection`) | No for the event log. Some session details need it |
| `host_inventory` | Three kinds: `accounts`, `services` and `tasks` | See section 1.3 | Yes. Unelevated, tasks are listed as `partial` |
| *outbound* (deferred) | Connections from web worker processes to the internet | Needs its own sensor; see section 1.4 | — |

#### 1.1 The exposure verdict

For each listener, the verdict comes from the **enabled inbound rules of the active firewall
profiles**:

- `open-to-any`: an allow rule matches the port with any remote address;
- `restricted`: allow rules match only some remote addresses;
- `blocked`: a block rule matches, or no allow rule does while the default inbound action is block;
- `local-only`: the listener is bound to loopback;
- `unknown`: the policy could not be read.

The verdict is labelled **"by the Windows Firewall rules"**, and it is never presented as
"reachable from the internet". Other WFP filters and callouts sit in the same path and decide too:
a network filter driver, an endpoint product, a provider's edge firewall. So a process that listens
is not proven reachable, and a rule that allows traffic does not prove that packets arrive.

#### 1.2 Unexpected restarts are events, not only a count

Each unexpected restart is recorded once, as an evidence event of kind `host.unexpected-restart`.
Duplicates are recognized by their System log record ID. The detail holds the time, the source event
and the bugcheck code with its name (`0x133 DPC_WATCHDOG_VIOLATION`). The first start reads the last
30 days, so the history is there immediately. Later starts read only what is new. The 30-day count
on the gauge is a query over these events, and it survives the System log being cleared or
overwritten.

#### 1.3 The inventory, without secrets

Only items that are **not Microsoft's** are listed. For services and tasks, that means the binary is
not Authenticode-signed by Microsoft. Tasks under `\Microsoft\` whose action is a Microsoft-signed
binary are skipped.

- **Accounts:** name, enabled, member of Administrators or of Remote Desktop Users, last logon, age of
  the password, and whether it never expires. The description is not read. The full name is read only
  in memory, for the indicator below, and is never stored, logged or returned.
- **Services:** name, display name, state, start mode, run-as account and the executable's path. The
  executable's signature is reported as `signed by <subject>`, `unsigned` or `not checked`.
- **Tasks:** path and name, state, run-as principal, last and next run, and the action's executable
  path with its signature.

**Arguments are never stored or shown.** A service's or task's arguments can carry a password or a
token, and an encoded command is the attacker's payload. In their place the fact records **flags**,
computed locally and then discarded:

- `has-arguments`;
- `encoded-command` (`-enc`, `-EncodedCommand`);
- `contains-url`;
- `user-writable-path` (the executable or a path argument is under a folder that users or
  `Everyone` can write).

The argument text never reaches the store, a log line or an answer.

**Signature checks are bounded.** `WinVerifyTrust` results are cached by path, size and last-write
time. Each snapshot verifies at most 300 binaries; the rest stay `not checked` until the next one.

**Are attackers trying the accounts' full names?** On the incident host, attackers tried names that
looked like the full names of real local accounts. A list like that does not come from a dictionary.
It comes from the server itself: its logon screen, or the months of the intrusion. So the accounts
snapshot computes one indicator, locally:

1. Read the full names of the local accounts, live, into memory.
2. Compare them with the distinct account names tried in the last 30 days of failed logons in the
   evidence store. The comparison ignores case, accents and repeated spaces.
3. Store only the result in the snapshot: `full_name_targeted` (true or false) and `matches` (how
   many local accounts had their full name tried). Never a name.
4. Discard the full names when the snapshot is written.

The indicator is a count, not a host detail. It is returned by the MCP tools and the analyst without
`mcp.host_details`, and shown on the RDP/SMB attacks panel. If the full names cannot be read, it is
`unknown`, never `false`.

A change between two inventory snapshots is recorded as an event of kind `host.inventory-change`:
an item added, removed, or changed in executable, account or signature. That is the "a task
appeared" signal. It complements the `wpshield.persistence` pack (ADR 0012), which sees the event
when it is logged. The inventory sees the state, including what was created while nothing was
watching.

#### 1.4 Outbound connections, deferred to their own ADR

Malwarebytes saw `php-cgi.exe` connect to the attacker's address on 2026-11-19, after the cleanup.
That is the most valuable host fact of all, and it is **not** in this ADR. A snapshot of the TCP
table every few minutes misses a callback that lasts two seconds. Seeing those reliably needs a
sensor: an ETW session on the kernel network provider, or high-frequency TCP table sampling. Either
one brings its own costs, permissions and bounds. It gets its own ADR. Until then the command center
shows the panel as **"not measured yet"**, so that absence is never read as "nothing goes out".

### 2. Honest about what it could not read

Every fact carries:

- its **read time**;
- a **status**: `ok`, `partial`, `needs-elevation`, `unreadable` or `not-measured`;
- for any status other than `ok`, a **reason** and the **remedy**, as `audit` and `preflight`
  already do.

A snapshot older than three times its cadence is shown as **stale**, with its age. An unreadable
fact is never rendered as an empty one: zero unexpected restarts and "the System log could not be
read" must not look alike.

### 3. Snapshots, cadence and storage

**The collector takes snapshots; readers never trigger a live read.** Polling would be the wrong
design here:

- The desktop refreshes every 5 seconds. Enumerating tasks and verifying signatures at that rate
  would make the monitor the heaviest process on the host.
- A trend needs history: "pools moved, week by week" and "restarts over 30 days" cannot come from
  live reads.
- Every surface shows the same snapshot with the same read time, so the CLI, the desktop and the
  analyst cannot disagree.
- A model can never make WPShield probe the host. The MCP tools and the analyst read stored
  snapshots only.

**Cadence:**

| Fact | Cadence |
| --- | --- |
| `host_health` | every 5 minutes. Unexpected restarts are read at start and every 15 minutes |
| `iis_sites`, `listening_ports`, `rdp_sessions` | every 15 minutes |
| `iis_posture` | at start and every 6 hours |
| `host_inventory` | at start and every 6 hours |

**Where the posture comes from.** The collector runs the audit's checks itself, read-only, on its
cadence. The CLI hands it the audit reader, as it hands it the IIS site list (ADR 0011, as built).
So the "pools moved" gauge moves without the operator remembering to run anything. A manual
`wpshield audit` also records its summary as a posture snapshot.

**This writes to WPShield's own evidence store only, never to the server.** No IIS setting, pool,
permission, service, task or firewall rule is touched, by the collector's posture snapshot or by
`wpshield audit`. The audit's closing line says exactly that: "Nothing on this server was changed. A
summary was recorded in WPShield's evidence store." When the store cannot be opened, the audit still
runs and its closing line says the summary was not recorded.

**Storage: schema 3, additive.** A store written by an earlier build keeps every row, as AGENTS.md
requires since schema 2, and a test opens a literal schema-2 store with the new code:

- `host_snapshots`:
  - columns: fact, kind, taken time, status, reason, and a JSON payload of at most 256 KB;
  - kept: the latest snapshot of every fact, all posture snapshots for 400 days (four a day), and
    other snapshots for 7 days.
- `host_health_hourly`: CPU average and peak, minimum free memory, and minimum free space per
  volume, for 90 days. This is what draws the trends.
- Events `host.unexpected-restart` and `host.inventory-change`, which follow the existing retention
  of `events`.

**Bounds:**

- at most 2,000 items per inventory kind and 500 listeners per snapshot;
- every name and path cleaned and bounded at 256 characters;
- at most 500 `host.inventory-change` events a day per kind; beyond that they are counted, not
  stored, and the overflow is recorded;
- a time budget per snapshot. A fact that exceeds it is stored as `partial`, never left half-written.

**Where it runs first: `evidence collect` only.** Like the web sensor, host facts start in
`evidence collect`, which runs elevated. Running them in the service under `NT SERVICE\WPShield`
needs a permission table per fact and the remedies for each. That comes later, in an amendment, when
the service collector reads the IIS logs too.

### 4. Never changes anything

ADR 0005 and AGENTS.md apply without exception. No fact, verb, tool or panel stops, starts, deletes
or reconfigures a service, task, account, firewall rule, IIS setting or file. Everything that looks
wrong comes with a remedy, which is printed text for a person to carry out by hand. A future action
of any kind would need its own ADR, and a confirmation outside the model (ADR 0008, section 2).

### 5. What leaves the host

Site names, account names, service and task names, executable paths and RDP source addresses are
**host details**. A list of them is a map of the server for whoever reads it. Every tool result goes
to the assistant's model provider (ADR 0008, section 7), so these details need their own gate.

**A new audited setting, `mcp.host_details`** (default `false`, `NextStart`). Why not
`mcp.detailed_records`:

- That setting governs **evidence detail**: single attempts and the account names attackers tried.
  This one governs **the host's own inventory**: what runs, as whom, from where.
- An operator who allows detailed records for one investigation should not silently export the
  server's map along with it.
- ADR 0010 refused "a second definition of what leaves the host" for the same content. This is
  different content, so a separate switch is the honest shape. ADR 0008, section 7 gets a paragraph
  naming it.

**With `mcp.host_details` false**, the tools return:

- counts, statuses, verdicts and gauges ("80 of 81 pools run as an administrator", "3 services with
  an unsigned binary");
- port numbers, protocols and exposure verdicts;
- the executable **file name** of a listening process (`mysqld.exe`), without its path, because an
  exposure verdict means nothing without it;
- restart times and bugcheck codes;
- the `full_name_targeted` indicator and its count of matches, never the names.

Names of sites, accounts, services and tasks, paths, and RDP source addresses are replaced by
`"withheld"`, and the answer says which setting would release them.

**With it true**, they are returned. Every value that names something is returned under `untrusted`
(ADR 0008, section 3). On a compromised host, the attacker chooses task names, service display
names and executable paths.

The CLI and the desktop show everything. They are local surfaces, and nothing they display leaves
the host.

### 6. Surfaces

**CLI:**

```text
wpshield host [health|sites|posture|ports|sessions|inventory <accounts|services|tasks>] [--live] [--json]
```

With no argument it prints a one-screen summary of every fact from the latest snapshots, each with
its age and status. `--live` reads the host directly and writes nothing. It is for when the collector
is not running, and the output says it is a live read.

**MCP tools.** The strict schemas of the analyst (ADR 0010) allow at most 24 optional parameters
across all tools and 16 union-typed ones, and the web tools of ADR 0011 still have to fit. So:

- `host_health`, `iis_sites`, `iis_posture` and `listening_ports` take **no parameters**;
- `rdp_sessions` takes one optional **named** range (`24h` or `7d`);
- `host_inventory` takes one **required** enum, `kind` (`accounts`, `services` or `tasks`; `all` since
  [ADR 0010](0010-an-optional-ai-analyst.md), amendment 12). It is one tool instead of three, and a required enum costs
  nothing against the optional budget;
- none takes a path, a name, a command or a query;
- explicit `from`/`to` ranges are not offered. If one is ever needed, the analyst's reduction keeps
  it off, as `ExplicitRangeTools` does today;
- the existing test that pins the optional-parameter budget covers the new tools. It fails the build
  before a request would fail at the provider.

All of them are read-only and non-destructive, so the analyst's guard (`McpAnalystTools.RequireReadOnly`)
accepts them unchanged.

**The desktop command center** is a home screen of panels. Each panel shows its data source's read
time and turns grey when its data is missing or stale. **Grey is never green.**

| Panel | Shows | Source | When there is no data |
| --- | --- | --- | --- |
| WPShield | Collector running, each sensor's coverage (Security log, RDP, IIS logs "N of M sites read"), age of the newest record | Evidence coverage, web sensor sites | "Collector not running since ..." in red; a sensor that is not covering says why |
| RDP/SMB attacks | Attempts per minute against the 7-day hourly median; decisions in force (Monitor); the most active network; **"attackers try your accounts' full names: yes (N)"** | Evidence, `decisions`, the `full_name_targeted` indicator | Gaps drawn as "no data", as in Attacks; the indicator shows `unknown` when the full names could not be read |
| Web | Requests per minute, rule findings, login and xmlrpc POSTs. **`WEB-OBS-001`**: red when above zero; green only when every site was read for the whole range | Web evidence (ADR 0011) | Incomplete coverage turns the `WEB-OBS-001` light grey, never green |
| Server health | Uptime; **unexpected restarts in 30 days, with their bugcheck codes**; CPU, memory and disk, with trends | `host_health`, `host_health_hourly`, restart events | Stale or unreadable snapshot: grey, with age and reason |
| Posture | The verdict first (amendment 4), then **Pools moved: N of M**, with a progress bar and its history; PHP mapped at the server level; writable site folders; FTP overlaps; time of the last posture snapshot | `iis_posture` | "No posture snapshot yet" in grey, with the remedy (start the collector elevated, or run `wpshield audit`) |
| Exposure | Each listener open to any address, with its verdict. Red for SMB (139, 445), RPC (135), SQL Server (1433), MySQL (3306, 33060), PostgreSQL (5432), VNC (5900) and WinRM (5985, 5986) when open to any. A port restricted to specific addresses is not red. The remedy shown is to restrict the rule to the addresses that need it, never to hide the port | `listening_ports` | `unknown` verdicts are listed as unknown, never as closed |
| Analyst | Enabled or off; runs and input tokens today against `analyst.daily_runs` and `analyst.daily_input_tokens`; time of the last report | Analyst store (ADR 0010) | Off is shown as off, not as an error |
| Outbound | — | Deferred (section 1.4) | Always "not measured yet: needs its own sensor" |

The window is built **after this ADR is accepted and the host facts layer is merged**, on the layer's
read API. That is the same order as the web view, which waited for its sensor.

## Consequences

- **The questions of the last two months get an answer on one screen:**
  - Did it crash again, and with what code?
  - How many pools are still administrators?
  - What is open to the world?
  - Did a service or a task appear?
- **The analyst can reason about the host**, from stored snapshots and, by default, without the
  host's names leaving it.
- **The collector does more work.** The cadences and the per-snapshot budget keep that bounded, and
  the first week measures it.
- **The store grows by a fixed amount.** Snapshots are pruned, and hourly health stays small.
- **A third-party filter driver can still make an exposure verdict wrong.** That is why the verdict
  names its source.
- **Outbound connections stay invisible** until their ADR is written. The panel says so.

## Alternatives considered

- **Sysmon.** Excellent data, including network connections by process. But it installs a kernel
  driver and a configuration on a production server, and that is the kind of change this host has
  already paid for. It may come back as an optional source in the outbound ADR.
- **WMI for everything.** One API, but slow on a busy host, prone to repository corruption, and the
  same subsystem attackers use for persistence. The native APIs above are faster and narrower. WMI
  stays a fallback, read-only, if one is needed.
- **A monitoring agent** (Zabbix, Wazuh, Prometheus `windows_exporter`). Mature, but it is another
  agent with its own listener and update channel on an exposed server. It does not speak WPShield's
  evidence or its honesty rules, and its gauges would sit in a second console. An export of
  WPShield's own snapshots to such a tool can come later, as a reader.
- **Live reads on every request.** Simpler, but there are no trends, the desktop becomes heavy, the
  surfaces disagree, and a model could make the host be probed. Rejected for the reasons in section
  3.
- **Reusing `mcp.detailed_records`.** Rejected in section 5: it governs different content.

## Decisions on acceptance (2026-11-25)

Pedro Hernández accepted this ADR with these six decisions:

1. **`mcp.host_details`** is a new audited setting, off by default, separate from
   `mcp.detailed_records` (section 5).
2. **Posture:** the collector runs the audit's checks every 6 hours, and a manual `wpshield audit`
   records its summary. Both write to WPShield's own evidence store only, never to the server, and the
   audit's closing line says so (section 3).
3. **The exposure red list stays:** SMB, RPC, SQL Server, MySQL, PostgreSQL, VNC and WinRM when open
   to any. A port restricted to specific addresses is not red. The remedy is to restrict, never to
   hide (section 6).
4. **Cadences and retention as written** (section 3).
5. **Account full names stay out** of the store, the MCP tools and the analyst. A local indicator,
   `full_name_targeted` with `matches`, records whether attackers try them, as a boolean and a count
   only (section 1.3).
6. **Host facts start in `evidence collect` only.** The service follows in an amendment (section 3).

## As built (2026-11-25)

Phase 1 (the host-facts layer, `wpshield host`, the audit's posture summary) differs from the text
above in these points:

- **The Microsoft filter is stricter than section 1.3.** A service or task whose binary is signed by
  Microsoft is still listed when it runs a script host (`cmd.exe`, `powershell.exe`, `pwsh.exe`,
  `mshta.exe`, `wscript.exe`, `cscript.exe`, `rundll32.exe`, `regsvr32.exe`, `certutil.exe`,
  `bitsadmin.exe`, `wmic.exe`, `forfiles.exe`, `curl.exe`) or carries an `encoded-command`,
  `contains-url` or `user-writable-path` flag: `cmd /c powershell -enc ...` is signed by Microsoft
  too. Services hosted in `svchost.exe` are judged by their `ServiceDll`.
- **Payload field names.** The accounts snapshot stores the indicator as `fullNameTargeted` and
  `fullNameMatches` (every payload uses camelCase field names); sections 1.3, 5 and 6 call them
  `full_name_targeted` and `matches`.
- **The attempt window is 14 days with the default retention, not 30.** The indicator compares the
  full names with the attempts of the last 30 days that are still stored in detail, and detailed
  attempts are kept `retention.raw_days` (14 by default). Wherever this ADR says "the last 30 days of
  failed logons", read "the detailed attempts still kept, 30 days at most".
- **Near-complete block lists do not block.** A block rule counts only when its remote addresses are
  `*`, `Any`, `Internet` or a whole-range literal. A block rule with a list that covers almost every
  address is treated as covering some addresses only, so it does not make a listener `blocked`: the
  verdict leans open, as section 1.1 asks when unsure.
- **With the owner unknown, a block rule for a program does not block.** An allow rule scoped to a program,
  an app container or a user is taken to apply to a listener whose program could not be named; a block rule
  with the same scope is not, so a verdict is never `blocked` on a rule that may not apply. The program is
  read from the kernel's image name when the process refuses to be opened.
- **No MCP tools yet, and `evidence collect` only.** The host-fact tools and the `mcp.host_details`
  gate they honour come in the next phase; the setting exists and is audited, and changes nothing yet.
  The service-hosted collector does not take host facts.
- **Patch level in `host_health`.** It holds, read-only, what Windows reports in three places that can
  disagree: `CurrentBuild`, `UBR` and `DisplayVersion` from
  `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`; the ProductVersion of
  `%SystemRoot%\System32\ntoskrnl.exe` (compared with `UBR` by revision only, since an enablement
  package raises `CurrentBuild` while the kernel file keeps the base build); and, from
  `Microsoft-Windows-WindowsUpdateClient/Operational`, the newest event 19 (install succeeded) whose
  title contains "Cumulative Update" - title cleaned and bounded at 200 characters, with its date and
  the days since - and the count of event 20 (install failed) in the last 30 days. An unreadable log is
  `unknown`, never "none"; "not found" says how far back the log reaches. WPShield has no offline
  source of the latest build, so it never judges a host "outdated".
- **The MCP tools exist (2026-11-26).** `host_health`, `iis_sites`, `iis_posture`, `listening_ports`,
  `rdp_sessions` and `host_inventory` answer from the snapshots through `HostFactsQueries` and honour
  `mcp.host_details`, frozen when the server starts like `mcp.detailed_records`; they take exactly the
  parameters of section 6, so the analyst is offered 24 optional parameters across 20 tools, both
  strict-tool-use limits. As built: `rdp_sessions` defaults to `7d` (section 6 names the two ranges but
  not the default; `7d` is everything the snapshot holds); restarts count as read only once the
  collector has recorded how far it read the System log (`HostFactsQueries.RestartsReadUntil`), and
  before that the count is `null`, never 0; a stored remedy, and a reason that is not a fixed code, can
  name a path or a site, so with `mcp.host_details` off only the reason code is returned and the remedy
  reads ``withheld (mcp.host_details); run `wpshield host` on the server to see it`` - with it on, both
  come back as untrusted text; a drive-letter volume name is shown, any other volume name is a path and is
  withheld; a service's or task's account is classified (`local-system`, `local-service`,
  `network-service`, `virtual-account`, `pool-identity`, `named-account`) so the kind shows while the
  name stays behind the gate; and the signer of a signature is always returned, as untrusted text. The
  "no MCP tools yet" bullet above applied to phase 1.
- **Refinements from the first real run (2026-11-26).** `wpshield host` on the incident host answered
  most questions and raised six more, all answered read-only and bounded:
  - **The rules behind an open port.** For a listener judged `open-to-any`, the snapshot keeps the
    display names of the enabled inbound allow rules that admit any address, at most five, cleaned and
    bounded at 120 characters - or, when no rule is needed, why (a profile in force with its firewall
    off, or a default inbound action of allow). A rule on any port is marked `[any port]`, and one scoped
    to a program `[program rule, any port]`: on the real host such a rule for a remote-control program
    admitted every address on its port and on a second port the program opened, while the port rule the
    operator had restricted by address looked like the whole story. One allow rule is enough in the
    Windows Firewall, so the remedy names every rule. `wpshield host ports` prints them under each red
    port, and with `--all` under every port open to any address. In MCP they are host details:
    `withheld` without `mcp.host_details`, untrusted text with it. Two scopes the verdict now honours,
    because a rule read through the firewall's COM interface carries them: a per-user rule
    (`LocalUserOwner`, the kind store apps install, whose program that interface does not report) and an
    app-container rule (`LocalAppPackageId`) do not admit traffic to a port the kernel (`System`) owns, or,
    for the second, to a program outside a `WindowsApps` folder. An owner nobody could read still keeps
    every rule: the open direction.
  - **How far back the logs reach.** `host_health` records, for the System, Security and Application
    logs, the maximum size, the record count, the time of the oldest record, and the most frequent event
    ID and provider among the newest 5,000 records with its share. On the real host a service in a
    start loop filled the 20 MB System log in hours and pushed a bugcheck record out before anyone read
    it. A log shorter than a week is called out, with the manual remedy (`wevtutil sl <log> /ms:...`).
    An unreadable log (the Security log, unelevated) is unknown with a fixed reason. The provider is a
    host detail in MCP.
  - **The patch level's fallback.** When the Windows Update log names no cumulative update - updates
    installed from a package or by a management tool write no event 19, which is what the real host
    showed - the newest installed hotfix is read from `Win32_QuickFixEngineering` (its ID and install
    date, labelled with that source); an unreadable list is unknown, never "no hotfix". A kernel file
    revision a little below the `UBR` is stated as normal, because not every update replaces
    `ntoskrnl.exe` (the real host: `UBR` 5761, kernel file 5756); a revision above it is stated as a fact.
  - **Services stuck in a start loop.** The services inventory adds `not-running` (set to start
    automatically and start-pending, paused, or stopped after a failure event - 7000, 7009, 7011, 7023,
    7024, 7031, 7034 - in 24 hours), `start-pending`, and `flapping` (ten or more state changes, event
    7036, in the last hour), from at most 5,000 System records of the last 24 hours matched by display
    name. On the real host five services sat in start-pending and wrote 4,986 of the newest 5,000
    System records.
  - **Microsoft task noise.** `wpshield host inventory tasks` folds the tasks under `\Microsoft\Windows\`,
    signed by Microsoft, that are listed only because they run a script host and carry no flag but
    `has-arguments`, into one counted line; `--all` shows them. They are still read and stored by the
    stricter rule of the first bullet: only the default display groups them.
  - **A bare program name is found where Windows finds it.** A task action that names `xcopy` or
    `sc.exe` without a folder is judged for `user-writable-path` in the system folder and then in the
    folders of `PATH`, never in the folder the collector was started from, which marked every bare name
    on the real host. A name found nowhere is not judged.

## Amendment 1: the service collects everything

The Windows service and elevated `wpshield evidence collect` use the same factory in
`WPShield.Host`, with the failed-logon feed, the IIS W3C sensor and the host-fact source. The
service runs continuously as `NT SERVICE\WPShield`. It remains the evidence writer while running.
`Evidence:CollectorOnly` starts it on loopback with zero site routes. The foreground verb validates
the same readers when the service is stopped.

This table describes **expected** readings inferred from the readers and Windows ACL defaults.
Custom channel ACLs, file ACLs and host policy can change the result. A denied read is recorded
with its status, reason and remedy. Confirm these rows from the service's recorded statuses on
the target host and record the results in a dated note. [IIS default permissions](https://learn.microsoft.com/en-us/troubleshoot/developer/webapps/iis/www-administration-management/default-permissions-user-rights) · [Windows well-known SIDs](https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids) · [SCM access rights](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) · [Remote Desktop session permissions](https://learn.microsoft.com/en-us/windows/win32/termserv/terminal-services-permissions)

| Fact or sensor and default service access | What a manual grant unlocks | Elevated validation |
| --- | --- | --- |
| Security 4625 failed logons — **expected** unavailable before Event Log Readers | Membership by SID `S-1-5-32-573` permits Security reads. Restart WPShield to pick up the new group token. | Verify events and channel access with `evidence collect` if policy restricts the service. |
| RdpCoreTS 140 — **expected** readable when its operational channel is enabled and accessible | Event Log Readers can extend access subject to that channel's ACL. | A restricted operational channel can require elevated `evidence collect`. |
| IIS W3C sensor — **expected** configuration and log access depend on the IIS configuration files and each site's log ACL | Read the named local configuration files **and the folder that holds them** to discover logging settings: with the files alone IIS does not answer (measured 2026-12-12 on Windows Server 2022 and 2025). A separate read grant to a site's W3C folder lets the service tail that site's logs. | Restricted or redirected configuration and log folders can require elevated `evidence collect`. |
| `host_health` — **expected** basic uptime, CPU, memory, volume and store readings. Event log horizons and patch details depend on channel or WMI access. | Event Log Readers adds the Security log horizon. IIS configuration read access can identify the IIS log volume. | Restricted event channels, WMI patch details and protected volumes may need elevated `host health --live` or `evidence collect`. |
| Unexpected restarts (System events) — **expected** when the System channel is accessible | Event Log Readers can unlock a restricted System channel where its ACL permits. | A denied System channel can require elevated `host health --live` or `evidence collect`. |
| `iis_sites` — **expected** unavailable or partial according to the IIS configuration and site-state APIs | Configuration file reads can unlock the site list, bindings, pools and log settings. | A full site snapshot, including protected status or identity information, can require elevated `host sites --live` or `evidence collect`. |
| `iis_posture` — **expected** `needs-elevation` for the complete audit | IIS configuration file reads can supply partial posture evidence. | Complete posture requires elevated `host posture --live`, `evidence collect` or `wpshield audit`. |
| `listening_ports` — **expected** listener tables. Owner images, service attribution and firewall details can be partial. | The documented IIS and Event Log Readers grants leave listener and firewall permissions as they are. | Complete ownership and firewall reads can require elevated `host ports --live` or `evidence collect`. |
| `rdp_sessions` — **expected** partial where Windows limits queries of other users' sessions or the LocalSessionManager channel | Event Log Readers can unlock the logon and reconnection history where the channel ACL permits. | Full session enumeration and identity queries can require elevated `host sessions --live` or `evidence collect`. |
| `host_inventory/accounts` — **expected** partial local account enumeration where policy permits. Group membership may be unknown. | Account and group enumeration keep their existing permissions. | Restricted account details and group membership can require elevated `host inventory accounts --live` or `evidence collect`. |
| `host_inventory/services` — **expected** service enumeration and readable states and registry entries | Event Log Readers can provide System log records used for service start-loop flags. | Protected service entries can require elevated `host inventory services --live` or `evidence collect`. |
| `host_inventory/tasks` — **expected** only the Scheduler folders and tasks readable by the service | The documented grants leave Task Scheduler permissions alone. | Protected folders and task definitions can require elevated `host inventory tasks --live` or `evidence collect`. |

The installer prints the optional [read grants by SID](../deployment.md#optional-iis-read-grants).
An operator applies the grants they choose. Web evidence and host snapshots stay outside the
decision engine.

## Amendment 2 - whether SQL Server writes its failed logins (2026-12-12, requested by Pedro Hernández)

Merging it accepts it. It closes the first known limit of [ADR 0009, amendment 3](0009-deciding-what-to-block.md): an
instance set not to record failed logins writes no 18456, and WPShield showed it like an instance nobody attacks.

**A new fact, `sql_login_audit`.** For every Database Engine instance on the host: its name, its login auditing (`none`,
`successful`, `failed`, `both` or `unknown`) and whether its service runs. Read every 15 minutes from the registry, in its
64-bit and 32-bit views: `Instance Names\SQL` under `HKLM\SOFTWARE\Microsoft\Microsoft SQL Server`, then one value,
`AuditLevel`, of each instance. No connection is made to SQL Server and nothing else of an instance is read. At most 50
instances. The store's schema does not change.

**What the value means.** It is a set of two flags: 1 records successful logins and 2 failed ones, so 0 is neither and 3 is
both ([SQL Server's `AuditLevel`](https://learn.microsoft.com/en-us/dotnet/api/microsoft.sqlserver.management.smo.auditlevel)). On the PC where this was built the value 2 writes 18456 and
no 18453 or 18454, even after a successful login; the other three values come from that page and were not measured. **A
missing value, one that is not a number or one outside 0 to 3 is `unknown`,** never on and never off.

**One judgement for every reader** (`SqlAuditState`), so the desktop, the CLI and the analyst cannot disagree:

| State | When |
| --- | --- |
| `failures-not-written` | At least one instance not known to be stopped is set not to write failed logins. Kept when the reading is old or partial, with its time |
| `failures-written` | Every running instance writes them, by a complete and current reading |
| `no-instance` | No instance runs here, by a complete and current reading |
| `unknown` | Never read, refused, partial, or older than three times its cadence |

Only `failures-written` and `no-instance` let a reader say that an empty list of SQL Server logins is a quiet one. A stopped
instance is not judged, because nobody can log in to it, and neither is a name an uninstall left without a service.

**Beside coverage, never inside it.** `sql-logons` says that the Application log was read; this says that SQL Server writes
to it. A snapshot speaks for the moment it was taken: no past interval is marked again.

**Where it shows.**

- **Protection:** the **SQL Server logins** chip is green only with a current good answer. It was green whenever the log was
  read, and its tooltip called an empty log quiet.
- **Attacks:** a banner names the instances that write nothing, with the remedy, in every range.
- **Command center:** the tile says `SQL Server writes no failures` or `SQL Server setting not known`.
- **CLI:** `wpshield host sql` (and `--live`), a warning under the SQL Server line of `wpshield attacks`, and
  `sqlServerLoginAuditing` in its JSON.
- **The service's log** says it once when the number of such instances changes, in counts.
- **The analyst and MCP:** every `sql-logons` coverage entry carries `login_auditing`: the state and the counts. **An
  instance's name never leaves,** whatever `mcp.host_details` says. `address_report` names that source too, which it left
  out. A guided question, **Blind spots**, asks for all of it. No new tool.

**WPShield never changes it.** The remedy is text for a person: the server's Properties > Security > Login auditing, in SQL
Server Management Studio. SQL Server applies it only [after a restart](https://learn.microsoft.com/en-us/ssms/configure-login-auditing-sql-server-management-studio),
which disconnects every application, and the remedy says so.

**Known limits.**

- It is the setting **as configured**. Between a change and the restart, SQL Server still does what it did before, and
  WPShield already reads the new value.
- The newest reading speaks for every range. Once the setting is corrected, a 30-day range reads as recorded over days when
  SQL Server wrote nothing: WPShield does not mark them, so remember the date you corrected it.
- An instance started with `-n` does not write to the Application log, and a server message can be set not to be logged.
  Neither is read.
- The service account is **expected** to read these keys: on the PC where this was built, `BUILTIN\Users` can. Confirm it
  from the recorded status, like the rows of amendment 1. A refused key is `unknown`, and `wpshield host sql --live`,
  elevated, reads it.

## Amendment 3 - a Remote Desktop logon after failures (2026-12-16, requested by Pedro Hernández)

Merging it accepts it. Every logon WPShield records is a failed one, so a password that was guessed looked like the end of
an attack: the failures stopped. This answers the question that matters next, "did one of them get in?", from evidence
WPShield already keeps.

**The rule.** A Remote Desktop logon or reconnection (LocalSessionManager 21 or 25, from the `rdp_sessions` snapshot) whose
address failed to log on to Windows **5 or more times in the 24 hours before it** (4625 and 140, from `auth_failures`). A
person who mistypes a password fails once or twice. A day, not 15 minutes: an attacker who paces the attempts stays under
any short window, and a password found slowly is found all the same. SQL Server logins are not counted: a login to SQL
Server is not a logon to Windows.

**Read, never stored** (`LogonsAfterFailures`, in `WPShield.Evidence`). It is computed when a reader asks, from the newest
snapshot and the stored failures: no table, no migration, no event, and nothing new in the collector. Local logons are left
out.

**Unknown is never clean.** A logon is clean only when failed logons were recorded for the whole day before it, by every
channel, and their detailed rows were not pruned yet. A run of the collector that could not read Remote Desktop's channel
counts as not recorded: under NLA that channel holds the address. Otherwise it is unknown, unless the failures that were recorded already reach the
threshold, which is a lower bound and still counts. "None" is said only for a current, complete snapshot that is not at its
1,000-logon limit and whose every logon could be checked.

**Where it shows.**

- **Command center:** **Remote Desktop logons after failures · 7 days** in the Logon attacks tile. Red with a count, 0 only
  when "none" may be said, and Unknown otherwise. Its tooltip names the newest one.
- **CLI:** `wpshield host sessions` marks each logon (`AFTER 6 FAILURES`, or `failures before: not recorded`) and says how
  many there were, with the remedy; `--json` carries `afterFailures`.
- **The analyst and MCP:** `rdp_sessions` gains `after_failures` (the rule, how many, how many could not be checked, and
  whether none is known) and, on each logon, `failed_before` and `after_failures`. The address stays withheld under
  `mcp.host_details`, and so does `failed_before`, unless the logon is one after failures: an exact count beside a logon
  time could single out the address in `top_sources`. The provider disclosure names the counts that leave. The daily review calls such a logon
  critical, and the guided question **Host health and exposure** asks about it. No new tool or parameter.

**The remedy is a person's.** "Was it you? If not, change that account's password and look at what changed since": new
accounts, services and tasks. Never "block it": the address already got in, and blocking it does not undo that.

**Evidence only.** It never reaches the decision engine, the proposals or the web block list, and a test fails if any file
but its readers names it.

**Known limits.**

- It matches the address, not the account: with NLA the failure that keeps the address (140) has no account name. So a
  failure from one address and a logon from another are not paired, and neither is a shared address told apart.
- It sees the 7 days of logons the snapshot holds and the failures `retention.raw_days` keeps (14 days by default). Once
  a logon's failures are pruned, a red logon turns unknown.
- It uses LocalSessionManager's events, not a type 10 event 4624, which WPShield does not store.

## Amendment 4 - the worst finding decides, and a snapshot names nobody (2026-12-23, requested by Pedro Hernández)

**Context.** The posture tile took its color from one number, the share of pools that no longer run as an administrator. With
every pool moved it was green, even when the same reading held a critical finding such as site folders any account can write
to. Two more defects were in the same path. `AUDIT-006` reports one finding per site and has the site's name in its ID and its
title, and the snapshot copied both, although this ADR says a snapshot holds IDs, severities and counts and never names; the
MCP server handed them on whatever `mcp.host_details` said. And the history kept the oldest 500 readings, so after about 125
days it stopped showing new ones.

**One verdict, read everywhere.** `PostureVerdict` is what the tile, `wpshield host posture` and `iis_posture` show:

1. **The quality of the reading first.** With no reading, or one that is not `ok`, is older than three cadences (18 hours) or
   could not look at everything, the verdict is `unknown` with a reason. What it found is still shown, as what it saw then.
   The service's account is not an administrator, so its own readings are often incomplete: the last complete one answers for
   its 18 hours, and every surface says that a later one could not look. An administrator's `wpshield audit` renews it.
2. **The worst finding second.** One critical finding makes it `critical`, whatever the progress bar says. A warning, which
   includes an account or a folder that could not be checked, makes it `warning`.
3. **`clear` is earned, and means no warnings**, not that nothing can be improved: PHP mapped for the whole server is
   information, and is still listed. Every check from `AUDIT-001` to `AUDIT-007` has a result, none is above information, and the counts
   agree. A check with no result is `unknown`, never passed.

The tile says the verdict in words before its color, and keeps the bar as progress. Beside a count it says how many more could
not be read.

**A snapshot holds no text from the audit.** Findings are stored as the check's ID, its severity and a count, one per check:
several `AUDIT-006` findings become the number of sites at the worst severity. The explanation is written by the reader, in its
own language. Rows an earlier build stored are cleaned each time they are read, because they are kept for 400 days; the names
stay in the file until then, behind the store's own permissions. `wpshield audit` still names the sites, on the console where a
person needs them.

**Known limits.** The verdict covers what the audit checks and nothing else. The history shows the newest 500 readings, and
`iis_posture` says when it reached that limit. It does not say what changed between two readings; that is left for later.

## Amendment 5 - the Windows settings that decide what one site hands over (2026-12-23, requested by Pedro Hernández)

**Context.** The audit measured what lets one compromised site reach the others, and stopped at IIS. What the same code
finds once it runs as an administrator was outside it: whether Windows keeps the clear-text password of everyone who signs
in (WDigest), stores or sends forms that are cracked in minutes (LM hashes, LM and NTLMv1 responses), and protects the
process that holds the passwords (LSA protection); and which old protocols the server still accepts. The operator asked for
one audit to pass when a site is installed, and these are part of the answer.

**Three more checks in the same posture.**

- `AUDIT-008`, passwords kept or sent in a weak form. WDigest on is critical, because attackers turn it on after a
  compromise and every password kept while it is on is already exposed. LM hashes and LM or NTLMv1 responses are warnings.
- `AUDIT-009`, old protocols the server accepts: the SMB 1 server, and SSL 3.0, TLS 1.0 and TLS 1.1 on the server side of
  Schannel. A warning, whose remedy starts with finding out who still uses them.
- `AUDIT-010`, LSA protection. Information when it is off: turning it on can stop an unsigned LSA plug-in or driver from
  loading, so it is advice and never decides the verdict.

The verdict needs ten checks instead of seven. The posture now means IIS and the Windows settings around it, and
`PostureVerdict` stays the one answer for both; the daily review's row becomes **IIS and Windows settings**.

**Read from the registry, judged by documented defaults.** The reader opens every key of the 64-bit view for reading only,
and a test scans its source for any registry write. By default any user may read these keys, so the service's own readings
carry them too; a key it cannot read is unknown. A value that is not set is judged by the default of the running build, and
only where Microsoft documents it: its table of Schannel defaults (Protocols in TLS/SSL, March 2025) covers Windows Server
2016 to 2025, and its page on LSA protection says `RunAsPPL = 2` is enforced only from Windows 11 22H2 and that only
Windows 11 clients turn the protection on by themselves. Outside what is documented, or when a value cannot be read, the
answer is unknown, which is a warning. The registry says what Windows applies when it starts, so a change waiting for a
restart reads as made; the report says so.

**Consequences.**

- A reading an earlier build recorded has no result for `AUDIT-008` to `AUDIT-010`, so its verdict is `unknown` until an
  administrator's `wpshield audit` records a complete one. The service's readings are incomplete, because its account is not
  an administrator, so they do not renew it by themselves.
- A Windows Server as installed, from 2016 to 2025, is a warning: it accepts TLS 1.0 and 1.1. That is deliberate. No current
  browser needs them, and the remedy begins by logging `CRYPT_PROTOCOL` to find the clients that do.
- The snapshot keeps its shape: IDs, severities and counts. The registry values stay in the console report and the
  `--output` file.

**Known limits.**

- It reads the registry, not the running LSASS process or the live Schannel state. Event 12 from Wininit says whether LSASS
  runs protected now.
- IIS can turn TLS 1.0 and 1.1 off for a single https binding; the check reads what Windows allows for all of them. What the
  server's own applications use as clients is not read.
- `RunAsPPL = 2` is counted from build 22621, the build Microsoft names; Windows Server 2025 shares a later one.
- SMB 1 is read from its driver's service key and the server service's `SMB1` value; `Get-SmbServerConfiguration` is what a
  person checks by hand.

## Amendment 6 - the audit seen from one site, and one pool for several sites (2026-12-23, requested by Pedro Hernández)

**Context.** The operator asked for one audit to pass when a site is installed. The audit answers for the whole server, and
on a host with dozens of sites the line about a new one is lost among the others'. What a new site gets wrong most often is not
on the list either: a site created inside an existing application pool runs as the same identity as the sites already there.

**`wpshield audit --site <name>`.** The same checks run over the same reading, and keep what concerns that site: the pool
of its root application, its folder, whether PHP runs there, every site that answers any host name and contains its folder
(or the sites it contains, when it is one), and the FTP folders it overlaps. The server's own settings stay in, because they
apply to the site too: a PHP mapping for the whole server, and `AUDIT-008` to `AUDIT-010`.

- **No second copy of any rule.** `AuditRunner` takes the site and narrows what each check looks at, so the two views cannot
  disagree about a site; a test compares them site by site on the worst case.
- **Unknown stays unknown.** A root application whose pool IIS does not list is a warning in every check that needs the pool.
- **It records nothing.** A run seen from one site looked at a fraction of the server. Recorded as the posture, a clean site
  would make a critical server read clear, so it never reaches the store, `--store` is refused with it, and the report's last
  line says why. A test runs it over a real store and finds no reading.
- **`wpshield setup` ends with it**, once the five steps pass, and in a dry run too, because it only reads. It is a
  verification and never a sixth step: whatever it finds, setup's exit code is the one of the five steps.

**`AUDIT-011`, a pool that serves more than one site.** A warning, by the pool of each site's root application. A stopped
site counts, because it shares the pool again when it starts; an FTP site does not, because it runs no code in its pool. It
joins the posture like the others, so the verdict needs eleven checks, and it reaches the analyst through `iis_posture`,
the answer it already has.

**Consequences.**

- A reading recorded before this amendment has no result for `AUDIT-011`, so its verdict is `unknown` until an
  administrator's `wpshield audit` records a complete one.
- The snapshot keeps its shape: the item count of `AUDIT-011` is the number of shared pools, never their names.
- Nothing new leaves for the analyst's provider beyond that count.

**Known limits.**

- Only the root application decides a site's pool. A site whose other applications run in another site's pool is not read
  as sharing it.
- The view from one site reads the whole server and keeps part of it, so it takes as long as the audit.
- A site's https bindings, its certificates and its WordPress are still outside the audit; the guide lists them.

## Revisiting this decision

- After two weeks on the incident host: the collector's CPU and time per snapshot, the store's
  growth, and how often signature checks run out of budget.
- When the outbound sensor's ADR is written: wire its panel and its tool here.
- Confirm the amendment's access expectations from the service's recorded statuses.
- When ADR 0007's dedicated reader group exists: reconsider which facts an unelevated desktop may read.
