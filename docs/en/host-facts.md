# Host facts

[Español](../es/datos-del-host.md) · [Documentation index](../README.md) ·
[ADR 0013](adr/0013-host-facts-and-the-command-center.md)

WPShield's evidence answers "who is attacking this server". Host facts answer "how is this server doing":
its health and unexpected restarts, its IIS sites and posture, what listens on the network and what the
firewall rules admit, who has a session, and which non-Microsoft accounts, services and tasks it runs.

Host facts are **read-only**. No fact, verb or snapshot stops, starts, deletes or reconfigures anything on
the server. Every remedy is text for a person to carry out by hand.

## Where the facts come from

`WPShield` takes the snapshots continuously as a Windows service and stores them in the evidence store
(schema 3). Elevated `wpshield evidence collect` validates the same readers with the service stopped.
`wpshield host` reads them. A model never makes WPShield probe the host: the MCP tools of the next phase read
stored snapshots only.

| Fact | What it holds | Read from | Cadence | Needs elevation |
| --- | --- | --- | --- | --- |
| `host_health` | Uptime, CPU, memory, free space per fixed volume (the IIS log volume marked), store size | `GetTickCount64`, `GetSystemTimes`, `GlobalMemoryStatusEx`, `DriveInfo` | 5 minutes | No |
| Patch level (in `host_health`) | `CurrentBuild`, `UBR` and `DisplayVersion`; the kernel file's version; the newest successful cumulative update with its date and the days since; failed installs in 30 days; when the update log names no cumulative update, the newest installed hotfix and its date | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, `ntoskrnl.exe` ProductVersion, `WindowsUpdateClient/Operational` events 19 and 20, `Win32_QuickFixEngineering` | 5 minutes | No |
| Log horizons (in `host_health`) | For the System, Security and Application logs: maximum size, record count, oldest record, and the event that fills the newest 5,000 records | The event log service, read-only | 5 minutes | For the Security log |
| Unexpected restarts | Each crash once, with its bugcheck code (`0x133 DPC_WATCHDOG_VIOLATION`) | System log 41, 6008 and 1001, grouped per crash | At start and every 15 minutes | No |
| `iis_sites` | ID, name, state, bindings, pool and pool identity **type** | The read-only IIS reader `wpshield audit` uses | 15 minutes | Yes |
| `iis_posture` | The audit's finding IDs, severities and counts, and "pools as an administrator: N of M" | The audit's own checks, read-only | At start and every 6 hours, and after every manual `wpshield audit` | Yes |
| `listening_ports` | Protocol, port, binding, owning executable, exposure verdict, and for a port open to any address the rules that open it | The TCP and UDP listener tables and the firewall policy (COM, read-only) | 15 minutes | For process names and some rules |
| `rdp_sessions` | Current sessions; RDP logons and reconnections of 7 days with their source address | `WTSEnumerateSessions`; LocalSessionManager 21 and 25 | 15 minutes | No |
| `firewall_blocks` | Your own inbound rules (group `WPShield`, a name that starts with `WPShield`, or a name listed in `firewall.rule_names`): name, state, action, ports and remote addresses as written, with the entries WPShield cannot check counted. At most 5,000 rules and 20,000 entries; more is `partial` | The same firewall read as `listening_ports` (COM, read-only) | 15 minutes | For some rules |
| `sql_login_audit` | Every SQL Server Database Engine instance: its name, whether it is set to write failed logins, successful ones, both or none, and whether it runs. At most 50 | The registry (`Instance Names\SQL` and each instance's `AuditLevel`) and the service control manager, read-only | 15 minutes | No |
| `host_inventory` accounts | Name, enabled, Administrators and Remote Desktop Users membership, last logon, password age | `NetUserEnum`, `NetLocalGroupGetMembers` | At start and every 6 hours | Yes |
| `host_inventory` services | Non-Microsoft Win32 services: state, start mode, run-as account, executable, signature, flags, and whether one is stuck in a start loop | The services registry key, the service control manager, and the System log's service-control records of 24 hours | At start and every 6 hours | Yes |
| `host_inventory` tasks | Non-Microsoft scheduled tasks: path, state, principal, last and next run, executable, signature, flags | The Task Scheduler (COM, read-only) | At start and every 6 hours | Yes |

Outbound connections from web worker processes (`w3wp.exe`, `php-cgi.exe`) are **not measured yet**: a
snapshot misses a two-second callback. They get their own ADR and sensor.

### Patch level: facts, never a verdict

The registry's build, the kernel file's version and the Windows Update log can disagree: a crash dump
can show an older kernel than the updates the update history lists. `wpshield host health` shows all
three side by side, says when the kernel file's revision differs from the registry's `UBR`, and counts
the days since the last successful cumulative update. A kernel revision a little **below** the `UBR` is
normal - not every update replaces `ntoskrnl.exe` - and is said so, as a fact. An unreadable update log
reads `unknown`, never "none"; "not found in the Windows Update log" says how far back the log reaches.

Updates installed from a package or by a management tool write no install event to that log. When it names
no cumulative update, `wpshield host health` adds the newest installed hotfix from
`Win32_QuickFixEngineering` - its ID and install date, labelled with that source - so "not found" still comes
with the last update Windows recorded. WPShield has no offline source of the latest build, so it never calls
a host outdated.

### How far back the logs reach

A crash is only countable while its record is still in the System log. `wpshield host health` shows, for the
System, Security and Application logs, how far back each one reaches, its size, and which event fills it:

```text
System log        reaches back 6 h (20.0 MB, 63,818 records); 99.7% of the newest 5,000 records are 7036 Service Control Manager
```

That line is a service in a start loop pushing the crash records out of a 20 MB log. A log shorter than a
week is called out with the manual remedy, `wevtutil sl <log> /ms:<bytes>`. The Security log needs
elevation; unelevated it reads `unknown (access-denied)`, never empty.

## Honest about what it could not read

Every snapshot carries its read time and a status: `ok`, `partial`, `needs-elevation`, `unreadable` or
`not-measured`. Anything other than `ok` names its reason and the remedy. A snapshot older than three times
its cadence is shown as **stale**. A fact never read says "no snapshot yet". Zero restarts and "the System log
could not be read" never look alike.

## Exposure, by the Windows Firewall rules

Each listener gets a verdict from the enabled inbound rules of the profiles in force: `open-to-any`,
`restricted`, `blocked`, `local-only` (bound to loopback) or `unknown` (the policy could not be read). The
verdict is always labelled **"by the Windows Firewall rules"** and never presented as "reachable": other
network filters, an endpoint product or a provider's edge firewall decide too.

**The program that owns the port.** The collector opens the owning process to read its path. A process that
refuses even that, as some service processes do to an elevated collector, is named from the kernel's own image
name, which needs no access to it, and only when that name maps to a drive letter. A listener whose program
still cannot be named reads `unknown`.

When unsure, the verdict leans open. With the program unknown, an allow rule scoped to a program is taken to
apply and a block rule scoped to one is not: a verdict is never `blocked` on a rule that may not apply. A remote-address
list is "restricted" unless it is `*` or `Internet`.

A rule scoped to a service applies only to the process that hosts that service. Windows' FTP passive rule names
`svchost.exe`, the FTP service and every port from 1024; one `svchost.exe` hosts many services, so WPShield reads which
services each process runs and keeps the rule off the ports the others own, such as Remote Desktop's. When the services
cannot be read the rule is kept, and a block rule scoped to a service does not decide a verdict.

A per-user rule (the kind store apps install) and an app-container rule admit traffic for their own app only:
they do not open a port the kernel (`System`) owns, such as 139 and 445. An owner nobody could read still
keeps every rule.

**Red:** SMB (139, 445), RPC (135), SQL Server (1433), MySQL (3306, 33060), PostgreSQL (5432), VNC (5900)
and WinRM (5985, 5986) when open to any address. Restricted to the addresses that need them, they are not
red. The remedy is to restrict the rule by hand, never to hide the finding.

**Which rule opens it.** For every port open to any address the snapshot names the allow rules that admit
any address, at most five: `wpshield host ports` prints them under each red port, and `--all` under every
other port open to any address. A rule on any port is marked `[any port]`, and one scoped to a program
`[program rule, any port]`. In the Windows Firewall one allow rule is enough, so a program rule that admits
any address on any port overrides a port rule restricted by address - restrict every rule listed. When no
rule is needed, the line says why: the firewall is off for a profile in force, or the default inbound action
is allow.

## Does SQL Server write its failed logins?

WPShield reads failed SQL Server logins from the Application log (event 18456). An instance writes them only while its
**login auditing** records failed logins. Set to `None` or `Successful logins only`, it writes none, and an empty list looks
exactly like an instance nobody attacks.

`wpshield host sql` shows every instance:

```text
  STATE     LOGIN AUDITING               FAILED LOGINS  INSTANCE
  running   failed logins only           written        MSSQLSERVER
  running   successful logins only       NOT WRITTEN    REPORTS
```

**To correct it, by hand:** in SQL Server Management Studio, the server's **Properties > Security > Login auditing**, choose
**Failed logins only** or **Both failed and successful logins**. SQL Server applies it [only after a restart](https://learn.microsoft.com/en-us/ssms/configure-login-auditing-sql-server-management-studio),
which disconnects every application: choose a quiet moment. WPShield never changes it.

- It is the setting **as configured**. Until SQL Server restarts, a change is not in force, although WPShield already shows it.
- `unknown` is never shown as fine: a refused key, a missing value or a reading older than 45 minutes say so.
- The **SQL Server logins** chip in **Protection** is green only when every running instance writes its failed logins, or
  when none runs. **Attacks** shows a banner while one does not. [ADR 0013, amendment 2](adr/0013-host-facts-and-the-command-center.md)

## The inventory never stores secrets

- **Arguments are never stored or shown.** A service's or task's arguments can carry a password or a
  token, and an encoded command is the attacker's payload. They are reduced to flags and dropped:
  `has-arguments`, `encoded-command`, `contains-url`, `user-writable-path`.
- **Non-Microsoft only.** A service or task whose binary is signed by Microsoft is left out, **unless** it
  runs a script host (`cmd.exe`, `powershell.exe`, `mshta.exe`, `rundll32.exe`, ...) or carries an
  `encoded-command`, `contains-url` or `user-writable-path` flag: `cmd /c powershell -enc ...` is signed by
  Microsoft too. Services hosted in `svchost.exe` are judged by their `ServiceDll`.
- **Signatures are bounded.** Embedded and catalog Authenticode signatures are checked with
  `WinVerifyTrust`, without revocation checks, cached by path, size and write time, at most 300 per
  snapshot. The rest read `not-checked` until the next snapshot.
- **Passwords and descriptions are never read.** Account full names are read into memory for one
  comparison and dropped (below).
- **Changes are events.** An item added, removed or changed (executable, account or signature) between two
  snapshots is recorded as `host.inventory-change`, at most 500 a day per kind; beyond that they are counted.
- **A bare program name is found where Windows finds it.** A task that runs `xcopy` or `sc.exe` without a
  folder is judged for `user-writable-path` in the system folder and then the folders of `PATH` - never in
  the folder the collector was started from. A name found nowhere is not judged.
- **Services stuck in a start loop are flagged.** `not-running`: set to start automatically but start-pending,
  paused, or stopped after a failure event in 24 hours. `start-pending`: waiting to start. `flapping`: ten or
  more state changes (System event 7036) in the last hour. A service in a start loop fills the System log and
  pushes the crash records out; stopping or fixing it is done by hand.
- **Quiet Microsoft tasks are folded.** `wpshield host inventory tasks` folds into one counted line the tasks
  under `\Microsoft\Windows\`, signed by Microsoft, listed only because they run a script host and carrying no
  flag but `has-arguments`. They are still read and stored; `--all` shows them.

### Do attackers know your account names?

At every accounts snapshot the collector compares the account names attempted in failed logons - the
attempts of the last 30 days still stored in detail, which is 14 days with the default
`retention.raw_days` - with the **full names** of the local accounts, in memory, ignoring case, accents
and spacing. It stores only whether any matched and how many:
"attackers try a real account's full name: YES (2)". The full names are never stored, logged or shown. A
match means the names leaked from this server, through its login screen or an intrusion.

### Did a guessed password get in?

`wpshield host sessions` marks each Remote Desktop logon whose address failed to log on to Windows **5 or more times in
the 24 hours before it** (`AFTER 6 FAILURES`), and the command center's **Logon attacks** tile counts them over 7 days.
Somebody may have guessed a password. Ask whether it was you; if it was not, change that account's password and look at
what changed since (`wpshield host inventory accounts`, `services`, `tasks`). Blocking the address is not enough: it
already got in. A logon whose day before was not recorded whole reads `failures before: not recorded`, and then "none"
is never said. It is read from the stored evidence, never stored, and it matches the address, not the account
([ADR 0013, amendment 3](adr/0013-host-facts-and-the-command-center.md#amendment-3---a-remote-desktop-logon-after-failures-2026-12-16-requested-by-pedro-hernández)).

## Commands

```text
wpshield host                                  every fact with its age and status
wpshield host health                           uptime, restarts with bugcheck codes, CPU, memory, volumes,
                                               patch level, how far back the logs reach
wpshield host sites | posture | ports | sessions | blocks
wpshield host sql                              SQL Server instances, and whether each writes its failed logins
wpshield host ports --all                      the rules behind every port open to any address
wpshield host blocks --all                     every rule and every address in it, not only the first 50 and 20,
                                               and up to 200 addresses seen again after a rule covered them
wpshield host inventory accounts|services|tasks
wpshield host inventory tasks --all            also the quiet Microsoft script-host tasks
wpshield host ... --json                       one JSON document
wpshield host ... --live                       read now, write nothing (run it elevated)
```

`wpshield audit` also records its summary - finding IDs, severities and counts, never names - as a posture
snapshot in WPShield's own evidence store. That is a write to WPShield, not to the server, and the audit
says so in its last line. An incomplete run (not elevated, IIS unreadable) is not recorded.

`wpshield host posture` starts with a verdict: `critical`, `warning`, `clear`, or `unknown` with the reason. The worst finding of
a current, complete reading decides it, never the progress of the pools
([ADR 0013, amendment 4](adr/0013-host-facts-and-the-command-center.md#amendment-4---the-worst-finding-decides-and-a-snapshot-names-nobody-2026-12-23-requested-by-pedro-hernández)).

## Store

Schema 3 adds `host_snapshots` (bounded JSON, at most 256 KB per snapshot, or 2 MB for `firewall_blocks`) and `host_health_hourly`.
Restarts and inventory changes are rows of `events`. Retention: the newest snapshot of every fact is always
kept, posture snapshots for 400 days, other snapshots for 7 days, hourly health for 90 days.
A `firewall_blocks` reading that changed nothing is kept once, and the older ones are also bounded together at 64 MB.

The migration is additive and one-way: once a schema-3 build opens a store, older builds refuse it. Update
the CLI and the desktop together, and start the WPShield service before opening the desktop.

## What leaves the host

The local surfaces (`wpshield host`, the desktop) show everything; nothing they display leaves the
server. What leaves is what an assistant asks `wpshield mcp` or the AI analyst for: the tools
`host_health`, `iis_sites`, `iis_posture`, `listening_ports`, `rdp_sessions` and `host_inventory`
([MCP server](mcp-server.md)). They answer from these snapshots only and honour the audited setting
`mcp.host_details` (off by default): with it off they return counts, statuses, verdicts, port numbers,
executable file names, restart times and bugcheck codes, and `withheld` for names, paths and addresses;
with it on, the names come back as untrusted text. `wpshield mcp` reads the setting when it starts.
`sql_login_audit` has no tool of its own: the coverage of SQL Server logins carries its state and its counts, and an
instance's name never leaves.
`firewall_blocks` has no tool of its own: your rules and their addresses stay on the server (ADR 0014, section 8).
The analyst's address tools say only whether each address they return is blocked (ADR 0014, amendment 6).
The desktop reads it locally to mark what you already blocked and to set it aside with **Pending only**
([operator reference](operator-reference.md#what-you-already-blocked), ADR 0014, amendment 4). `wpshield host blocks`
also lists the addresses a whole rule covers that the evidence saw again afterwards
([do your blocks hold?](operator-reference.md#do-your-blocks-hold), ADR 0014, amendment 7).
