# ADR 0009 — Deciding what to block

- **Status:** Accepted on 2026-11-25, with the amendments below
- **Deciders:** Pedro Hernández (maintainer)
- **Affects:** `WPShield.Evidence`, the evidence collector, the settings catalog, `wpshield`, the
  desktop's Attacks view and Protection window, the MCP `decisions` tool

## Context

ADR 0006 settled *that* WPShield blocks host-wide and *how* the kernel drops traffic. ADR 0007 gave
WPShield a store with a `decisions` table nobody fills yet. What neither decides is **which address
deserves a block, for how long, and which addresses never do**. That is the part a user sees first:
RdpGuard's main window is a count of blocked addresses, and a Protection panel for WPShield would be
the same. It is also the part most likely to hurt the operator: the incident host's legitimate
administrators connect from dynamic addresses behind mobile carriers, and a rule that blocks one of
those locks out the person who would fix it.

The evidence available is failed Windows logons (Security 4625 and RdpCoreTS 140), paired so one
attempt counts once. Its source address was confirmed by a TCP handshake, so it is evidence a sender
cannot forge (ADR 0006, section 5). The incident showed four patterns: single addresses with
thousands of attempts, one /24 network sending from two dozen addresses, names that do not exist
tried in bulk, and a botnet that sent one request per address.

## Decision

**A decision engine turns live failed logons into decisions with a rule, a reason and an expiry. It
starts in Monitor: every decision is recorded as "would block" and nothing is enforced.** Block mode
becomes selectable only when the ADR 0006 enforcer exists and its validation has passed.

### 1. Live evidence only

The engine sees records that arrive after the process started, after pairing. It is never fed
history read at start, and it never rebuilds state from the `decisions` table (ADR 0007, section 5).
A restart forgets everything, which costs at most one more window of attempts before a decision is
made again; that is the price of a block that can never outlive the process that made it.

### 2. Rules

Stable, untranslated IDs. Each rule's thresholds are settings (section 6).

| Rule | Fires when | Decision | Default |
| --- | --- | --- | --- |
| `HOST-AUTH-001` | One address fails N times within W minutes | would block the address for D | 10 in 10 min, 60 min |
| `HOST-AUTH-002` | One address tries M account names that **do not exist** within W | would block the address for D | 4 in 10 min, 6 h |
| `HOST-AUTH-003` | K different addresses of one /24 (IPv4) or /64 (IPv6) fail within W | would block the network for D | 8 in 10 min, 60 min |
| `HOST-AUTH-004` | One **existing** account fails from A different addresses within W | report only, no block | 10 in 10 min |

`HOST-AUTH-002` is faster than `001` on purpose: a colleague who mistypes a password names a real
account; guessing names is what attackers do. `HOST-AUTH-004` reports instead of blocking because
the attack it detects is spread across addresses that 001 and 003 handle as they accumulate, and
blocking every address that ever touched one account would block shared networks wholesale.

RdpGuard's defaults are 3 failures in 24 hours and a 24-hour block. WPShield starts less aggressive
on wrong passwords and more aggressive on guessed names, and the first week on a real host in Monitor
is what tunes it.

### 3. Repeat offenders

An address that triggers again within 7 days of a previous decision gets twice the previous
duration, up to 7 days. The memory of previous decisions is in-process (section 1).

### 4. Addresses the engine never decides against

Checked when a decision is made and again when it would be enforced:

- the **allow-list** (`defense.allow`: canonical addresses and networks, none wider than /16 or /48);
- every address **bound on the host itself**, loopback, link-local and unspecified addresses - sites
  on a shared host call the host's own public address;
- **private ranges** (RFC 1918, ULA, CGNAT 100.64/10) unless `defense.include_private` is true;
- an address that **holds a Remote Desktop session** at that moment (the lockout guard of ADR 0006;
  amendment 2 says what counts as a session).
  If the connection table cannot be read, the decision is refused, not made: "nobody could look" is
  not "nobody is connected".

A decision the list stopped is recorded as `protected`, with the reason, so the operator can see what
would have happened to an address they trust.

### 5. Bounded

Per-address, per-network and per-account state each hold at most 100,000 entries and evict the
least recently seen. At most 10,000 decisions are active; past that, new ones are refused and the
refusal is recorded. Expiry is recorded too (`expire`), so the audit trail says when a block ended.

### 6. Settings

New catalog entries, validated and audited like every setting (ADR 0007's amendment):
`defense.mode` (only `monitor` is accepted until the enforcer exists; `NextStart`),
`defense.allow`, `defense.include_private`, and per rule its count, window and duration. Changing a
threshold applies at the next evaluation (`NextUse`) and says so.

### 7. Visible

Every decision goes to the store's `decisions` table with its rule, target, reason (the counts that
triggered it), the evidence channel that asked, mode and expiry. The CLI gains a view of active and
recent decisions, the desktop's Attacks view shows "would block" per address, the MCP `decisions` tool
already reads the table, and the Protection window counts them.

## Consequences

- **Thresholds will be wrong at first.** Monitor exists so that is measured, not suffered.
- **Shared addresses** (carrier NAT, an office behind one address) are the main false-positive risk.
  The allow-list, the private-range default, the guessing rule's focus on nonexistent names and the
  lockout guard are the four answers; the `protected` records show where they fired.
- **The one-request-per-address botnet is not stopped** by any per-address rule. The benchmark must
  show it as a known gap.

## Alternatives considered

- **RdpGuard's defaults.** Too aggressive for administrators behind carrier NAT, and they treat a
  mistyped password the same as a guessed name.
- **Reputation feeds or shared block lists.** A different evidence grade (somebody else's
  observation); a later decision.
- **Persisting decisions and restoring them at start.** Rejected by ADR 0006 and ADR 0007: it turns
  every past mistake into a permanent one.

## Revisiting this decision

- After one week of Monitor on the incident host: compare `would block` and `protected` records with
  what the operator expected, and adjust defaults in a dated amendment.
- When the enforcer of ADR 0006 passes its validation: allow `defense.mode = block`, in its own change.

## Amendment - as built (2026-11-25)

The engine shipped in Monitor with these departures from the text above. Each one closes a gap the
text left open; none widens what the engine may decide against.

- **A repeat is measured from the end of the previous decision**, not its start. Measured from the
  start, an address released after a 7-day decision and re-offending at once would fall back to 60
  minutes.
- **While a decision is in force, the target's failures are ignored**, exactly as an enforced block
  would have dropped them. One record per decision, not one per attempt.
- **A protected target is not reconsidered for the rule's duration, and a refused one for one window.**
  A fact that stays unreadable produces one `refused` record per window.
- **An unreadable list of the host's own addresses also refuses a decision**, like an unreadable
  Remote Desktop table.
- **`HOST-AUTH-004` names no account.** Its target is the address that completed the pattern. The MCP
  `decisions` tool returns targets and reasons whatever `mcp.detailed_records` says, so an account
  name in a reason would leave the host through a door that is otherwise closed.
- **A second bound:** 1,000,000 items inside each map, besides 100,000 entries, because an entry count
  alone does not bound memory. The count settings top out at 100, 50, 64 and 100.
- **A clean stop ends every decision on the record** (`expire`), because that is when an enforced
  block would end. "In force" means made since the engine's start in this process, unexpired, and
  only while the collector is recording.
- **Known edge:** when the catch-up read holds a 4625 and its paired 140 arrives live, the engine sees
  that single attempt.

The settings, the action vocabulary and `wpshield decisions` are documented in
[the network sensor design](../network-sensor-design.md).

## Amendment 2 - a connection is not a session (2026-11-30, accepted by Pedro Hernández)

**This amendment widens what the engine may decide against.** Section 4 protects an address that
holds a Remote Desktop session. As built, any established connection to the Remote Desktop port
counted as one, and an attacker's own attempt is such a connection.

**What the real host measured.** In 7 days of Monitor with partial coverage, 34 decisions were
reached, and this check stopped 10 of them (29%). Those 10 were about three single addresses, and
nine were `HOST-AUTH-002`, names that do not exist. The operator says none of the three is theirs.
Windows had recorded no Remote Desktop logon from them, or from their /24 or /64, in a log that
covers all 7 days and reaches back before Windows last started. Coverage was partial, so 10 is a
minimum. Why they were connected at that moment, through an attempt still open or a connection held
on purpose, is not known.

**Decision.** An address holds a Remote Desktop session when both are true:

- it has an established connection to the Remote Desktop port **now**;
- Windows recorded a logon (event 21) or a reconnection (25) from that address **since it started**,
  in `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational`.

A network is protected when one address in it meets both. The rest of section 4 does not change, and
unreadable connections still refuse the decision.

**Unsure is never narrower.** Every connection counts as a session, as before, when:

- the log cannot be read, is switched off, holds a record that does not fit its template, or takes
  more than 2,000 records or 2 seconds to read;
- the log may not reach back to when Windows started;
- an open session matches no connection, as can happen behind a Remote Desktop Gateway, or its
  address cannot be read. A console session (`LOCAL`) needs no connection.

The decision is recorded as `protected` with its own reason, so this is never mistaken for a session
that was checked: `connected to Remote Desktop; its logons could not be checked (access-denied)`, or
`connected to Remote Desktop; an open session matches no connection`.

**How it is read.**

- It is a live read, made after the connections, at most once per evaluation and only when the target
  has a connection. It never uses the `rdp_sessions` snapshot of ADR 0013: host facts do not reach
  the engine.
- A session is open when its newest logon, logoff (23), disconnection (24) or reconnection since
  Windows started is a logon or a reconnection. The user name is never read.
- A logon up to one day before the calculated start still counts. The start is the current time minus
  the time since Windows started, so a clock corrected after a logon could place that logon before it.

**Who reads it.** WPShield is a tool for administrators, and its requirements are met by one. That
does not make the service an administrator: it also runs the gateway, which parses traffic from the
Internet, so it stays `NT SERVICE\WPShield`. The requirement is the one the Security log already
has: an administrator adds the service to Event Log Readers. On the Windows 11 PC where this was
built, the log's permissions let that group and every service read it. The service on the real host
has not been checked yet. If it cannot read the log, the reason says `access-denied` and the check
works as before.

**What it costs.**

- Someone who fails many times **before** logging on is no longer protected by being connected. The
  allow-list is the answer: add your address before any block is enforced, and update it when it
  changes.
- **The previous rule can return with nothing broken.** The log has a fixed size (1 MB on the PC where
  this was built) and overwrites its oldest records. When it no longer reaches back to when Windows
  started, the reason says `log-too-short`, and past 2,000 of the records it reads, `log-limit`.
  Other events fill it too. Whether failed attempts write to it, as on a host without Network Level
  Authentication, was not checked: if they do, an attacker could bring the previous rule back. An
  administrator can enlarge the log by hand, which helps only with `log-too-short`. WPShield never
  changes it.
- If the log was switched off when someone logged on and was switched back on later, their logon is
  missing and nothing shows it.
- An address shared by an operator who logged on and an attacker is still protected while either is
  connected.
- On the one host measured, the recorded address matched the connection, for one direct session.
  Elsewhere the third case above is the safeguard, and it works only while that session is open.

**The enforcer uses the same rule.** The lockout guard of
[ADR 0006](0006-network-layer-blocking.md) asks the same function, by its amendment of 2026-11-30.

**Revisit** when the real host has run this for a week: compare the `would-block` and `protected`
records with the numbers above, by reason.

## Amendment 3 - SQL Server logins (2026-12-09, accepted by Pedro Hernández)

**This amendment widens what the engine may decide against.** Failed SQL Server logins are live
evidence like failed Windows logons, and SQL Server login names are stored like account names. Pedro
Hernández decided both on 2026-12-09.

**What is read.** Event 18456 in the Application log, written by a Database Engine instance: the
provider is `MSSQLSERVER` or `MSSQL$<instance>`, checked in code because the event log's query
language has no prefix match. From each record the collector keeps the login, a reason code and the
client's address.

| SQL Server's reason | Code | Says the login exists |
| --- | --- | --- |
| Password did not match that for the login provided. | `bad-password` | yes |
| Could not find a login matching the name provided. | `unknown-account` | no |
| An error occurred while evaluating the password. | `disabled` | yes: a disabled login and a wrong password |
| An attempt to login using SQL authentication failed. Server is configured for Windows (or Integrated) authentication only. | `sql-auth-off` | not known |
| anything else | `other` | not known |

- **The reason text is never stored.** SQL Server writes into it the database the client asked for,
  which is text the client chose. Only an exact English phrase becomes a code.
- **Logins from the network only.** `<local machine>`, a named pipe and a loopback address are not
  read. On the PC where this was built, every 18456 came from a local application with a stale
  connection string. Kept, it would have headed the Attacks view, made a real login of the host its
  "most tried account", and given the engine nothing to act on.

**How the rules count them.**

- An address's failures add up across services: ten wrong SQL Server passwords and ten failed Remote
  Desktop logons are twenty failures for `HOST-AUTH-001` and `HOST-AUTH-003`, with the same thresholds.
- An account belongs to its service: the SQL Server login `sa` and a Windows account `sa` are two
  accounts for `HOST-AUTH-002` and `HOST-AUTH-004`.
- A SQL Server login is never paired with a Windows record. SQL authentication writes no 4625 beside
  its 18456.
- `sql-auth-off` is a failure for `HOST-AUTH-001` and never evidence that a name exists or does not.
- A decision SQL Server asked for says so: its `requested_by` is `mssql-18456`.

**Coverage of its own.** The SQL Server sensor records its intervals under the source `sql-logons`,
apart from the Windows logon collector's `auth-failures`, so neither vouches for the other. A log it
cannot read is its own gap, with its reason: Windows logons keep being recorded, and the sensor tries
again every minute. The first start catches up as far back as the raw retention, at most 20,000
records; later starts resume where its coverage ended. The catch-up is stored and never decided on,
like the Windows one.

**Measured.**

- On the PC where this was built (SQL Server 17.0, in English): an unknown login and a disabled `sa`,
  tried over the network, wrote the second and third reasons above, each with `[CLIENT: <address>]`.

**Known limits.**

- An instance whose login auditing records no failed logins writes no 18456, and the sensor cannot
  tell that from a quiet instance. The host fact `sql_login_audit` reads the setting and every reader of
  these records says it ([ADR 0013, amendment 2](0013-host-facts-and-the-command-center.md)).
- A translated instance writes its reasons in its own language: every attempt is `other`, which
  counts for `HOST-AUTH-001` and `HOST-AUTH-003` and never for `HOST-AUTH-002` or `HOST-AUTH-004`.
- Attempts while a login is locked out (18486), and logins that expired or must change their password
  (18487, 18488), are other events and are not read yet.
- The hourly aggregates add both services together. Past the detailed retention, which service an
  attempt came from is no longer known; the counts stay exact.

**Revisit** when the host has run it for a week: compare the decisions `mssql-18456` asked for with
what the operator expected.
