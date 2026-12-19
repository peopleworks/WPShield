# ADR 0014 — Analysis and proposals: WPShield proposes, the operator blocks

- **Status:** Accepted (2026-11-29, Pedro Hernández), with the eight decisions recorded at the end
- **Deciders:** Pedro Hernández (maintainer)
- **Affects:**
  - `WPShield.Evidence`: a proposals read API;
  - `wpshield`: a new `proposals` verb and a `host blocks` view;
  - the desktop's Networks tab;
  - the settings catalog.

  **Not affected:** the decision engine of ADR 0009, the enforcer of ADR 0006 and the MCP tools.

## Context

On the first real host, blocking 10 addresses by hand removed about 95% of the Remote Desktop
attempts.

- **How the operator found them:** he exported tables and ranked them in a spreadsheet.
- **How he blocked them:** with `netsh` rules he typed himself.
- **What he does not have:** a record of what he blocked, when or why, or whether each block still
  matters.

What he asks for next:
- the analysis inside the tool;
- the block command written for him;
- the blocks gathered in one group, and read back as a list;
- statistics on what each block changed;
- a candidate rule of his own: an address that tries accounts that do not exist four times is a
  candidate, is watched for seven days, and is then blocked;
- a list he can paste into the hosting provider's network firewall, which drops traffic before it
  reaches the server.

What exists today:

- **Analysis.** The Networks tab (#166) ranks attacking networks and draws their Pareto. "N networks
  make 80% of the attempts" is answered.
- **Decisions.** The engine of ADR 0009 turns live failed logons into decisions: a rule, a target, a
  reason and an expiry. They are recorded as "would block" in Monitor. They live in the process and are
  never restored from history: a block nobody decided must never outlive the process that made it.
- **Firewall.** Every firewall change is manual (AGENTS.md, ADR 0005). WPShield reads the firewall
  rules, read-only, for the exposure verdict (ADR 0013).

What is missing is the step the operator already takes by hand, every day, with no record: from what
the evidence showed over days to a block he makes himself. This ADR gives that step a method, a
record and a measurement. It changes neither of the two guarantees above.

## Decision

**WPShield proposes; the operator blocks.**
- A proposal is computed from the decisions the engine already recorded, over days.
- It is never written to `decisions`, never reaches the engine, and WPShield never runs anything.
- WPShield prints the command and its undo, and the operator runs it.
- WPShield then reads the operator's rules back, read-only, and reports what they changed.

### 1. A proposal is not a decision

"History is never the source of a block" (AGENTS.md) and ADR 0009's rejection of persisted blocks
protect the *automatic* path. There, nobody decides, so nothing may outlive the process. Here a person
decides each block by running a command, and WPShield's part ends at text.

The resulting rule is as permanent as any rule an administrator writes. To keep it from turning a past
mistake into a permanent one, every generated rule carries a review date. The read-back flags rules
whose date has passed (section 6). Removing a rule is the operator's call.

When the enforcer of ADR 0006 exists:
- its blocks stay engine-made and process-lifetime;
- it never creates, changes or removes a rule that section 5 calls the operator's;
- proposals never feed it.

### 2. Candidates and proposals, from the engine's own decisions

There is no second threshold vocabulary. A proposal is built on the would-block decisions the engine
already records (`HOST-AUTH-001`, `-002` and `-003`). They come with the engine's thresholds, its
protected list and its tuning in Monitor. The operator's rule is `HOST-AUTH-002` (four nonexistent
account names within 10 minutes) plus persistence over days. Persistence is the part this ADR adds.

Each target is an address, or a /24 (IPv4) or /64 (IPv6) network, and is in exactly one state:

| State | When | Default (unmeasured) |
| --- | --- | --- |
| `candidate` | At least one would-block decision about it within the lookback | lookback 7 days |
| `proposed` | Its first decision is at least `observe_days` old, and it had a decision within the last `still_active_hours` | 7 days, 48 hours |
| `quiet` | It was a candidate, and had no decision within `still_active_hours` | — |
| `blocked` | An operator rule (section 5) covers it | — |
| `refused` | Section 3 forbids proposing it; the reason is shown | — |

- **Network roll-up.** A network is proposed instead of its addresses in two cases: when
  `network_rollup` of its addresses are proposed (default 2), or when `HOST-AUTH-003` decided against
  the network itself. That means fewer rules, and it matches how attackers rent ranges.
- **`observe_days = 0`** proposes at the first decision, for an operator who prefers speed to
  certainty.
- **Every default is unmeasured.** The weeks of Monitor decisions already stored on the real host are
  what tune them, in a dated amendment.
- **Coverage.** A target whose observation window has a coverage gap says so. "Quiet" during a period
  nobody recorded is not quiet.

### 3. Never against the operator

**In the Windows Firewall a block rule wins over an allow rule.** So a proposed /24 that contains the
operator's own address would beat his own Remote Desktop allow rule. A target is therefore `refused`,
and no command is ever printed for it, when it is or contains:

- an address or network in `defense.allow`, or an address bound on the host itself;
- a private, loopback, link-local or unspecified address (ADR 0009, section 4);
- an address that holds a Remote Desktop session now (amendment 2). If the connections cannot be
  read, every target is refused: "nobody could look" is not "nobody is connected";
- the address of the operator's current connection, when the surface can know it. The desktop can, as
  in its Settings window.

Two more limits:
- **Nothing wider than a /24 or a /64** is ever proposed.
- **A label describes an address and never allows or blocks one** (AGENTS.md). A labelled target is
  shown with its label but not treated differently. The operator protects his own addresses with the
  allow-list, which the desktop's **Allow…** action already writes.

### 4. The command, built from parsed values only

One rule per target. PowerShell is the default form:

```powershell
New-NetFirewallRule -DisplayName "WPShield block 203.0.113.0/24" -Group "WPShield" -Direction Inbound -Action Block `
  -RemoteAddress 203.0.113.0/24 -Profile Any `
  -Description "WPShield proposal: 1284 attempts 2026-11-20..2026-11-29 (HOST-AUTH-002); review by 2027-02-27"
# Undo:
Remove-NetFirewallRule -DisplayName "WPShield block 203.0.113.0/24"
```

`netsh` cannot set a group. Its form is the same rule with the same name, and the name prefix is what
makes it the operator's (section 5).

- **Only generated values reach a command.** The address is parsed and printed again in canonical
  form. Numbers and dates are formatted invariant. No account name, path, user agent or other stored
  text reaches a command: attacker-chosen text in a command is an injection into an elevated shell.
- **Scope.** By default the rule blocks all inbound traffic from the target, because failed logons
  arrive on more than one service; Remote Desktop with Network Level Authentication logs a network
  logon. `--ports` narrows the rule to the ports the operator names.
- **Web cross-check (ADR 0011).** When the target also sent ordinary web requests in the lookback,
  the proposal says so before the command: *"this network also visited your sites: N requests on M
  sites; an all-ports block blocks those too."*
- **Bound.** At most `max_commands` per run (default 50), ranked by share of attempts.
- **WPShield never runs them.** The proposal code starts no process and calls no firewall-writing
  API. A test checks the assembly for both, as the IIS write-boundary test does.

### 5. Reading the operator's rules back

- **Which rules are the operator's.** A rule is the operator's when its group is `WPShield` or its
  name starts with `WPShield`, ignoring case. That includes rules written before this ADR, such as a
  `netsh` rule named `WPShield_RDP_Block`.
- **How they are read.** Through the same read-only firewall read as `listening_ports` (ADR 0013), on
  its 15-minute cadence. They become a new fact, `firewall_blocks`, with:
  - name, group, enabled, direction and action;
  - the remote addresses, parsed; what does not parse reads `unknown`;
  - the ports;
  - the review date, when the description carries one in the generated form.
- **Names and descriptions are text the operator can edit.** They are cleaned and bounded, and never
  trusted. A review date that does not parse is no review date.
- **Windows keeps no creation date for a rule.** WPShield records when its snapshots first saw each
  one.
- **A rule that is the operator's but allows traffic, is disabled, or is outbound** is listed as what
  it is, never counted as a block.

### 6. Impact, honestly

- **Before: measured.** For each operator rule, the attempts its addresses made in the 7 days before
  WPShield first saw the rule, and their share of all attempts then.
- **After: not visible in the logon evidence.** A firewall block drops the traffic before Windows logs
  a logon, so the evidence cannot see what the blocked addresses keep trying. It says "not visible",
  never 0.
- **Overall.** Attempts per day across the range, with a marker where each rule appeared. This is the
  trend the operator saw by eye.
- **Later phase.** If the operator turns on Windows Firewall logging of dropped packets, WPShield reads
  that log, read-only, and counts the drops per operator rule. That is the only honest "after", and it
  needs a manual step, whose command WPShield prints.
- **Review.** A rule past its review date is flagged *review*. So is a rule whose addresses made no
  attempt in the 30 days before it was seen.

### 7. A list for the provider's network firewall

- **Contents.** One canonical CIDR per line, ranked by share, at most `max_commands`. Beside it, a CSV
  with share, attempts, first and last seen. Section 3's refusals apply.
- **No provider API and no credentials.** The provider's own rule limits apply. The list is ordered so
  that when the limit is reached, what is cut is what mattered least.

### 8. Surfaces

- **`wpshield proposals`** reads the store:
  - `[--range 7d] [--json]`;
  - `[--commands powershell|netsh] [--ports <list>]` prints each command with its undo, under a header
    saying *"run these yourself, elevated; WPShield never runs them"*;
  - `[--export cidr|csv]` prints the provider list.
- **`wpshield host blocks`** shows the `firewall_blocks` fact with its impact.
- **Desktop.**
  - The Networks tab shows each row's state.
  - **Copy command** puts the command on the clipboard; nothing runs.
  - A **Blocked by you** list shows the impact chart.
- **MCP and the analyst.** No new tool, because the analyst's strict-schema budget is full. When a
  later amendment frees room, the analyst may explain proposals in prose. It never creates a proposal,
  a rule or a command. A detection rule an AI suggests is text in a report, reviewed by a person and
  shipped through a pull request like any other rule.

### 9. Settings

New catalog entries, audited, all `NextUse`:

| Setting | Default |
| --- | --- |
| `proposals.lookback_days` | 7 |
| `proposals.observe_days` | 7 |
| `proposals.still_active_hours` | 48 |
| `proposals.network_rollup` | 2 |
| `proposals.max_commands` | 50 |
| `proposals.review_days` | 90 |

## Consequences

- **The operator gets a record he can read:** what he blocked, when, why, and whether it still matters.
- **Hand-made rules are permanent until removed.** Review dates and the *review* flag are the answer.
  Removal stays a person's call.
- **After a block, its attempts are invisible to the logon evidence** until drop logging is read.
  WPShield says so instead of drawing a zero.
- **An all-ports block of a /24 can block legitimate visitors from it.** The web cross-check shows
  when that is likely, and `--ports` narrows the rule.
- **The firewall grows.** That growth is bounded per run, and the network roll-up limits it.

## Alternatives considered

- **WPShield writes the rules itself.** Rejected. AGENTS.md and ADR 0005 keep the firewall manual. An
  elevated tool that writes firewall rules is a lever an attacker wants, and one wrong rule locks out
  the operator. A later ADR may revisit this, with a confirmation outside the model (ADR 0008,
  section 2). **[ADR 0015](0015-blocking-from-the-desktop.md) does**, for one rule at a time from the desktop.
- **Thresholds counted directly over failed logons.** Rejected: a second vocabulary beside the
  engine's, tuned separately, disagreeing at the edges.
- **A country allow-list for Remote Desktop.** Deferred.
  - It needs address-to-country data, which a later map ADR brings, offline.
  - It is blunt: automated attacks also come from cloud ranges inside allowed countries.
  - On-demand access is the stronger answer for Remote Desktop, and gets its own ADR.
- **The provider's firewall API.** Deferred. It needs credentials stored on the host.
- **Shared block lists or reputation feeds.** Rejected, as ADR 0009 rejected them: somebody else's
  observation, not this host's evidence.

## Decisions on acceptance (2026-11-29)

Pedro Hernández accepted all eight decisions as recommended:

1. Proposals are built over the engine's decisions, with the states and unmeasured defaults of
   section 2.
2. The refusals of section 3, including the operator's current connection and nothing wider than /24
   or /64.
3. The default scope is all inbound traffic; `--ports` narrows it; the web cross-check warns.
4. A rule is the operator's by group `WPShield` or name prefix `WPShield`; it is read back as the fact
   `firewall_blocks` every 15 minutes.
5. A review date 90 days out in every generated rule, and the *review* flag.
6. Impact: "before" is measured and "after" says "not visible"; reading the firewall drop log is a
   later phase.
7. The provider list is plain CIDRs, at most 50, with no provider API.
8. No new MCP tool now.

## As built (2026-11-29)

`wpshield proposals` ships first, with the six settings. These are the departures from the text above:

- **The read-back as a fact comes next.** The `firewall_blocks` fact, `wpshield host blocks` and the impact view
  (section 6) arrive in the following change. Until then, `blocked` comes from a read-only read of the firewall at the
  moment the verb runs.
- **The web cross-check (section 4) is narrower than written, and comes with the read-back.** The web evidence keeps a
  row per address only for addresses it counts against: findings, observations or many client errors (ADR 0011).
  Ordinary visitors from a network are counted per site and hour, never per address. The warning will say what the
  web evidence kept for the target and that ordinary visitors are not counted, rather than imply a measurement it
  cannot make.
- **The operator's current connection (section 3)** is checked where the surface can know it: the desktop, when it
  shows proposals. The CLI relies on the Remote Desktop check, which protects an operator connected over Remote Desktop
  and refuses every target when the session table cannot be read.
- **A network the engine decided against, still only observed,** is proposed as soon as `network_rollup` of its
  addresses are proposed. Its addresses are listed as its members.
- **A mask in a rule's remote addresses is read only when it is dotted** (`203.0.113.0/255.255.255.0`).
  `IPAddress.TryParse("24")` reads `24` as the address `0.0.0.24`, so a prefix length must never be read as a
  mask.

## Amendment 1 - returners, measured over the attempts (2026-11-29, accepted by Pedro Hernández)

**What the first real run measured.** On the first real host, every target had a decision on exactly one day: attackers
came in one-day bursts and left. With `observe_days` at 7, nothing was ever proposed. Widening the lookback to 30 days
changed nothing either, for two reasons:
- the engine is younger than the evidence: it started recording decisions on 2026-11-25;
- it decides only while the collector runs, and the store showed dozens of coverage gaps.

The stored attempts reach further back. Three addresses of one /24 had attempts from before the engine existed, so they
had come back, and a view built on decisions alone could not see it.

**Decision.** Persistence is measured over the attempts; the decision stays the way in.

- **The decision is still the gate.** A target is considered only if the engine decided against it within the lookback.
  That keeps the engine's thresholds and its protected list.
- **A new way to `proposed`.** A target that had attempts on at least `proposals.return_days` distinct UTC days within
  the lookback is a **returner**, proposed whether it is active now or not. The days come from the hourly aggregates,
  which reach back as far as the store does. A returner that is quiet today is what a standing rule is for. Its reason
  reads *came back: attempts on N days*.
- **The observation path of section 2 stays:** first decision at least `observe_days` old, and a decision within
  `still_active_hours`.
- **The roll-up, the refusals and `blocked` are unchanged.** A network rolled up from returners counts the distinct days
  of all its addresses.
- **New setting:** `proposals.return_days`, default 2, from 2 to 30, `NextUse`.
- **Every surface shows both measures:** days with attempts and days with decisions.

## Amendment 2 - the same session check as the engine (2026-11-30, accepted by Pedro Hernández)

Section 3 refuses an address that holds a Remote Desktop session now. What counts as one is decided once, in
[ADR 0009, amendment 2](0009-deciding-what-to-block.md): a connection now and a recorded logon or reconnection since
Windows started. It changes proposals in two ways:

- **More targets can be proposed.** Proposals count only would-block decisions. An attacker whose own attempt was open
  when a rule fired was recorded as `protected`, so that decision never counted. It is now a would-block. Records
  already stored do not change.
- **A connection alone no longer refuses a target.** When `wpshield proposals` runs, a target that is connected but
  has no recorded logon can still be proposed. When the logons cannot be checked, or an open session matches no
  connection, every connected target is still refused, and the reason says why. When the connections cannot be read,
  every target is still refused.

The operator's own address still belongs on the allow-list, which is checked first.

## Amendment 3 - the read-back as a fact (2026-12-08, accepted by Pedro Hernández)

The operator asked to see, wherever an address appears, that a network he blocked is blocked. He blocks in the Windows
Firewall and keeps his blocks in two rules named `WPShield_RDP_BLOCK` and `WPShield_WEB_BLOCK`, which section 5 already
counts as his. The first step is the fact that section 5 decided and the as-built section left for later.

**Built now.**

- **`firewall_blocks`**, read every 15 minutes from the same read-only firewall read as `listening_ports`, as its own
  job. It keeps the operator's inbound rules, each with its name, group, state, action, protocol, ports and profiles, its
  remote addresses as written, and the review date when the description carries one in the generated form.
- **Unknown is never "not blocked".** An entry WPShield cannot check, such as `LocalSubnet`, is kept and counted. An
  unreadable firewall stores no rules, only a reason. Past 200 rules, 8,000 entries or 160,000 characters of entries, the
  snapshot is `partial` and the affected rules are marked truncated: what they leave out is unknown. *(Raised to 5,000 rules
  and 20,000 entries by ADR 0015, amendment 2.)*
- **`wpshield host blocks`** lists the rules, with `--all` for every entry and `--live` for a read that writes nothing. A
  rule limited to some ports says so: an address it covers can still reach the other ports.
- **Still not through MCP (section 8):** the analyst has no tool for it, and the rules and their addresses stay on the
  server.

**Departures from section 5.**

- **Inbound rules only.** The firewall read behind `listening_ports` reads inbound rules, so an outbound rule of the
  operator's is not listed, rather than listed as what it is.
- **No first-seen date yet.** It comes with the impact view (section 6), which needs it. Until then, a snapshot is the
  earliest evidence of a rule, and snapshots other than the newest are kept 7 days. A rule created before the impact view
  ships is dated by the first snapshot that view sees, not by when it was made.
- **`wpshield proposals` still reads the firewall live** to mark `blocked`, with the same test for which rules are the
  operator's.

**Next, in their own changes.**

1. **Rule names the operator chooses**, besides the group and prefix `WPShield`, which always count. It is a setting
   that proposals and this fact both use, so the CLI and the desktop cannot disagree.
2. **Marks wherever an address appears:** Attacks, Web, Networks and Protection. A mark names the rule and when the rules
   were read. A missing, stale, unreadable or truncated reading is shown as such, never as "not blocked".
3. **The impact view** of section 6.

## Amendment 4 - the marks, and what is left to do (2026-12-08, accepted by Pedro Hernández)

The second step of amendment 3. The operator works his blocks with the 80/20 of the Networks tab: block the few networks
that make most of the attempts, then look again. Once they are blocked, they stay at the top of the list and hide what
comes next.

**Built now.**

- **One index, `OperatorBlockIndex`,** built from the newest `firewall_blocks` snapshot. Every view asks it, so no two
  views can disagree. It answers whether a rule of the operator's covers an address or a network **whole** or **partly**,
  names the rule, and says when the rule is limited to some ports. A rule on every port wins over one limited to ports,
  and a whole cover over a partial one.
- **A "Firewall" column** in Attacks, Web, Networks, a network's addresses and Protection: *Blocked by you*,
  *Blocked on TCP 3389* or *Partly blocked*, with the rule's name, which is shown as untrusted text. A row blocked whole on
  every port is muted.
- **"Pending only"**, one choice for the Attacks, Web and Networks tabs, sets aside the rows blocked whole on every port
  and says how many it set aside. In Networks it ranks what is left again. In Logons and Web, its share and cumulative
  share become shares of the networks still listed. The list is the channel's ranked top and the channel's total
  includes attempts with no address, so these are shares of the list, never of the channel, and the note under the
  table says so. The 80% line then marks the networks worth blocking next.
- **Every footer states the reading:** how many rules block, how many entries, how many WPShield could not check, and when
  they were read.

**Unknown is still never "not blocked".** Rows are set aside only on a complete, current reading. A reading older than
three collector cycles (45 minutes), a `partial` one, an unreadable firewall or no snapshot at all leaves "Pending only"
off, and its tooltip says why. An old or partial reading still marks what it knew, and a window left open judges its
reading again at every render. A network that is only partly covered, or covered only on some ports, on one protocol or
on some firewall profiles, is marked and never set aside: part of it may still reach the host. The snapshot does not say
which profile is active, so a rule on some profiles is never taken as covering.

**Unchanged.** It is evidence. Nothing here reaches the decision engine, its protected list or `AddressProtection`, and
nothing changes the firewall. The desktop reads the store read-only, as before. The analyst still has no tool for it.

## Amendment 5 - rule names the operator chooses (2026-12-08, accepted by Pedro Hernández)

The first item that amendment 3 left for its own change. Group `WPShield` and a name that starts with `WPShield` still
always count. An operator whose older rules have other names lists them in **`firewall.rule_names`**: up to 20 entries of
1 to 64 printable characters, each matching a rule whose name is it or starts with it, without regard to case.

- **One setting, every reader.** `wpshield proposals` marks `blocked` with it, the collector's `firewall_blocks` read
  takes it from the store's settings at every read (on the loop thread, which alone touches SQLite), and
  `wpshield host --live` reads it from the store when it can, and goes without it when it cannot. The CLI and the desktop
  cannot disagree about whose a rule is.
- **A name says whose a rule is, never what it does.** A rule that matches is still read for what it is: an allow rule is
  never a block, a disabled rule never counts, and its addresses are checked like any other's.
- It is a catalog setting with the usual audit: `NextUse`, validated, recorded in `settings_history`, edited in the
  desktop's **Settings** window as a list.

## Amendment 6 - the analyst knows what the operator blocked (2026-12-08, accepted by Pedro Hernández)

Amendment 3 kept `firewall_blocks` out of MCP (section 8). This amendment lets one answer through, and no more: for each
address an analyst tool already returns, whether the operator's own rules block it. It reads `OperatorBlockIndex`, as
the desktop does (amendment 4).

- `top_sources`, `web_top_sources`, `source_history` and `address_report` carry a `firewall` state for the address and a
  `network_firewall` state for its /24 or /64: `blocked`, `limited` (with the ports, protocol or profiles), `partly`, `not_blocked` or `unknown`.
  Each answer carries a `firewall_reading` with its state, read time and counts.
- **The rules and their address lists still stay on the server.** No tool lists the rules, and the answer about one
  target never includes the other entries of the rule that covers it.
- The rule's name leaves only with `mcp.host_details`, as untrusted text (ADR 0013, section 5).
- `not_blocked` is said only on a complete, current reading in which every entry was understood; otherwise the state is
  `unknown`.

ADR 0010, amendment 7, records the analyst's side: what the disclosure now says.

## Amendment 7 - do your blocks hold? (2026-12-08, requested by Pedro Hernández)

The operator blocked networks by hand and asked whether the rules work. The store can answer part of that, and only
that part: an address a rule closes today that the evidence saw again after the rule covered it.

- **Covered since** comes from the kept `firewall_blocks` readings: the oldest reading of an unbroken run of complete
  readings, no more than three cadences apart, in which a rule closed the address on every protocol, port and profile.
  A gap, a partial or truncated reading, or the rule leaving and coming back ends the run. A run that reaches the
  oldest kept reading says **at least since**.
- An attempt counts only between the cover time and the newest reading. Hourly rows that straddle the cover time
  count once, so every count is a lower bound. The read is bounded and takes the newest hours first; when it is cut,
  an empty answer says it proves nothing.
- **Judged:** rules on every protocol, port and profile only. `auth_failures.port` is the remote port, so the store
  cannot say whether an attempt reached a port a limited rule closes; those rules are listed as not judged.
- Web rows with a protection reason (proxied site, own address, allow-list, private range) are left out: the firewall
  did not see the logged address.
- The wording is **seen again**, never "failed", and the output names the usual reasons: the firewall off for the active
  profile, the rule changed between readings, a gateway or proxy that hands the address on. **Quiet is never offered as
  proof**, and a gap in the evidence for the span is said.
- **Where:** `wpshield host blocks` and its `--json`, from the store only. No MCP tool, no analyst answer, no desktop
  view yet, no new table and no migration. Nothing reaches the decision engine, and WPShield still never changes the
  firewall.

## Amendment 8 - the web block list, one rule with a switch (2026-12-10, accepted by Pedro Hernández)

The operator asked to block web attackers now, with a switch he can turn on and off easily. Automatic blocking waits
for the enforcer of ADR 0006 and its trials, and those trials exist because the enforcer adds WPShield's own WFP
filters. A Windows Firewall rule is what the operator already makes by hand on the same host, so the web list uses one.
He chose the manual form: WPShield still never runs a command. Since [ADR 0015, amendment 1](0015-blocking-from-the-desktop.md),
the desktop can also apply the list after a confirmation.

**Who goes on the list.** An address that sent, within `proposals.web_days` (7), at least `proposals.web_min_requests`
(2, never fewer) distinct requests, counted by site and normalized path, that a rule scoring 100 on its own matched.
These are the rules that refuse a request alone in the gateway's Block mode, the ones narrow enough that the score
cannot be wrong (AGENTS.md): a `.env` or `.git` request, IIS configuration, credential stores, backup copies, PHPUnit's
runner, a script under `uploads` or in an asset folder. The qualifying score is read from each stored rule hit, so a
rule added to the catalog at 100 counts without a second list.

- **Never counted:** the rules that observe at 30, the `WEB-OBS-*` observations (ADR 0011, amendment 1 - an
  observation decides nothing, which also keeps `wp-login.php` and `xmlrpc.php` brute force out of this list until it
  is measured), findings of a site in `http.proxied_sites`, and findings of a protected address.
- **Distinct requests, not requests.** A crawler that follows one stale link twice sends one distinct request; a
  scanner that asks every site for `/.env` sends one per site. One address blocked on web ports is blocked for every
  site on the host, so one request is never enough.
- **Refused** as in section 3: the allow-list, the host's own addresses, private ranges, an address holding a Remote
  Desktop session, and everything when the session table cannot be read. On web ports the session check guards no
  lockout; it stays because a refusal that depends on which rule is asked for is one more thing to get wrong.
- **Addresses only, never a network.** On web ports a /24 blocks visitors; the roll-up of section 2 does not apply.
- **Not a decision.** Built from history, like every proposal; nothing reaches the decision engine (ADR 0011). *(Since
  [ADR 0016](0016-automatic-blocking.md), stage 1, the operator can let the open desktop apply the list by itself. It is
  still not a decision of the engine.)*

**One rule.** `WPShield web`, group `WPShield`, inbound, block, TCP 80 and 443 only, every profile, at most 1,000
addresses, most distinct requests first. The firewall documents no limit; tools that keep block lists in rules split
them at a thousand. The `firewall_blocks` read-back keeps 8,000 entries and 160,000 characters across all rules; a full
web rule takes 1,000 entries and, when every address is IPv6, about 75,000 characters, because Windows writes each one
back as a range. Limited to web ports, it can never cut Remote Desktop, SMB or SQL Server, and section 3's lockout concern does not arise.

**The commands, PowerShell only.** `wpshield proposals --web --commands powershell` prints:

- **Apply:** one line that creates the rule, switched on, the first time, and after that refills its addresses and
  restores its TCP 80 and 443 shape, never touching whether it is on. **A block lasts about `proposals.web_days`:** a
  blocked address sends no more requests, so it leaves the list that long after it was blocked, at the next apply; if it
  comes back, two distinct requests list it again. The line is long, so the output says to save it to a file and run the
  file; a test parses a 1,000-address line with Windows PowerShell 5.1 and looks up every parameter it names. `netsh` cannot ask whether a rule exists, nor refill one without deleting it, which
  would lose the switch.
- **The switch:** `Disable-NetFirewallRule -DisplayName 'WPShield web'` and `Enable-NetFirewallRule`, and the removal,
  printed as comments so that pasting the whole output never flips it.
- **Never an empty list.** A block rule with no remote address blocks every address; on web ports that takes every site
  down. With nothing listed, no apply line is printed, and the code refuses an empty list or anything but single
  canonical addresses.

**Read back.** `wpshield proposals --web` says whether the rule exists, whether it is on, how many addresses it holds,
whether its shape was changed, and which listed addresses it already holds. An enabled rule with no remote address, `*`
or `Any` blocks every address; that is said first, with the command that switches it off, and it is never read as
holding the list. The rule's name makes it the operator's
(section 5), so the desktop marks show it as limited to TCP 80 and 443, and amendment 7 lists it as not judged. **It is
never the block of an address that tries logons:** a logon proposal covered only by `WPShield web` stays proposed,
because Remote Desktop is still open to it.

**What it does not do.** It cuts the scanners that come back. It cannot stop the first visit of a new address: the IIS
log arrives up to a minute late, and the list is only as fresh as the last time it was applied: by the operator, or every
15 minutes once that is turned on (ADR 0016). It does not see a shell
driven by requests that look ordinary (ADR 0011, amendment 1). Stopping one request as it arrives is the gateway's job.

**Where:** `wpshield proposals --web`, with `--json` and `--commands powershell`. No MCP tool, as section 8 decided; no
desktop view yet; no new table and no migration.

## Amendment 9 - the web block list in the desktop and the analyst (2026-12-10, requested by Pedro Hernández)

The operator asked for the web view in the desktop, and for the analyst to keep up with everything WPShield gains.
This amendment replaces amendment 8's "no desktop view yet" and lets the list into three analyst answers. No new MCP
tool is added, so section 8 still holds; no table and no migration either.

**The desktop.** The Attacks window gains a **Web block list** tab. Like the CLI it runs `WebBlockQueries` through
`ProposalsCommand.ReadWeb`, so the two cannot disagree.

- **A new live reader, on demand.** It is the desktop's first live read of the Windows Firewall and of the host's Remote
  Desktop sessions, the same reads `wpshield proposals --web` makes. It happens when the tab opens and on **Refresh**,
  never on the **Live** tick. A test fails if the Web tab ever reads the firewall. It writes nothing to the store or the
  firewall. Tests and screenshots pass a synthetic firewall and protection; only the real window wires the live ones.
- **Same states, same refusals.** The rule state, the every-address warning in red, and unknown when the rules cannot be
  read. The table has the CLI's states and refusal reasons, the latter in the operator's language.
- **Save script…** saves the script the CLI prints, word for word except for the header lines that say how it was saved, ASCII and with a byte
  order mark. It reads the list again at the moment of saving, so an address that opened a session since the tab was
  read is refused before anything is written. When nothing is listed it is disabled: one function,
  `WebBlockSet.Commands()`, decides for the CLI and the desktop.
- **Apply now…** came later and is the only button here that changes the firewall, after a confirmation
  ([ADR 0015, amendment 1](0015-blocking-from-the-desktop.md)). Its code is outside this tab's file.
- **Copy: switch off / on** puts the switch on the clipboard. Nothing runs: the tab's code joins the proposal sources in
  the scan that forbids starting a process, and the file is written by `ScriptFile`, which does nothing else.

**The analyst.** The strict-schema budget is full, so the list rides on answers the analyst already has:

- `web_summary` carries the list in counts: listed, listed and not yet in the rule, watching, refused by reason.
- `web_top_sources` carries each address's state and whether the rule holds it.
- `address_report` carries the whole entry for one address.

**From the store only.** The analyst never triggers a live read, so:

- **Refusals** come from what the store knows (the allow-list, special addresses, private ranges), as codes. The
  collector already marks the host's own addresses it knew when it wrote the request, and those never count.
- **The rule** comes from the `firewall_blocks` snapshot. "Not created" is said only on a current, complete reading;
  `in_rule: no` only when the rule's entries were all kept and understood; anything else is unknown.
- **The note says it:** the CLI and the desktop also refuse this host's own addresses and any address that holds a
  Remote Desktop session, read live, and may list fewer.
- **What never leaves:** the rule's address list. No command either: the analyst names `wpshield proposals --web` and
  never writes the firewall command. The disclosure and ADR 0010, amendment 8, say what leaves. A guided question,
  **Web block list**, asks the analyst for it.

## Amendment 10 - a site behind a proxy now never counts (2026-12-15, from the December assessment)

The log of a site behind a CDN or a proxy shows the proxy's address, which is why `http.proxied_sites` exists. The
sensor marks each request with what the setting said when it wrote it, and the list read only that mark. A site added
late kept its earlier requests for the list's whole window, `proposals.web_days`, and an attacker who had sent them
through the proxy could get the proxy listed: every visitor coming through it would lose every site, and with the
automatic refresh of ADR 0016 nobody would be looking.

- **The list asks what is true now.** `WebEvidenceQueries.ProxiedNow` answers with every site the sensor marks as
  proxied and every site named in `http.proxied_sites`, read when the list is built, by name as IIS compares it.
  `WebBlockQueries` leaves those sites out, and the confirmation that turns the automatic refresh on shows them as never
  counting, so the two cannot disagree. A site taken out of the setting keeps its marked requests out, the safe
  direction. An address listed only through such a site leaves the rule the next time the list is applied.
- **It says so.** The tab, `wpshield proposals --web` and `web_block_list` (`sites_behind_a_proxy_left_out`) say how
  many sites were left out. No table, no migration and no new setting: the stored rows keep their mark.

## Amendment 11 - Cloudflare is never listed, and code in a path counts (2026-12-19, requested by Pedro Hernández)

Two things the list got wrong. It could hold an address of Cloudflare's network, and every visitor of a site behind
Cloudflare shares those addresses. And it never held an address that only sent the attack on CVE-2026-142748: those requests
matched only `IIS-PATH-001`, which scores 60, and the list asks for one rule at 100.

- **An address Cloudflare publishes as its own is refused.** `WebBlockQueries` asks `CloudflareRanges` itself, after the
  caller's check, so the CLI, the desktop, its refresh, the scheduled task and the analyst cannot disagree. The reason is
  shown, and the analyst gets the code `cloudflare_address`. An address already in the rule leaves it the next time the list
  is applied.
- **The ranges are a copy in the program,** taken from Cloudflare's published lists on 2026-12-19. WPShield fetches nothing.
  A range added later is unknown until a release carries it. `http.proxied_sites` stays the answer for every other proxy.
- **A site is not called "behind Cloudflare" from this.** An attacker can send from Cloudflare's network to any site, and the
  store keeps the addresses of suspicious requests, not of every visitor, so it cannot tell.
- **What it costs:** whoever scans from Cloudflare's network is never listed, not even for a site that does not use Cloudflare.
  Blocking the visitors of a site that does is worse. The gateway's rules still refuse each such request in Block mode.
- **`IIS-PATH-003`, score 100:** source code in the path of an ASP.NET cookieless request, the shape of the attack on
  CVE-2026-142748. `IIS-PATH-001` keeps its 60, because an odd path alone can be a sloppy client. The gateway runs the new
  rule too. It patches nothing: only Microsoft's updates close the flaw.
- **Not retroactive.** A stored finding keeps the rules it was written with, so an address enters by the new rule only when it
  sends again.
- **The block by hand is unchanged** (ADR 0015): the operator names the address, and nothing yet warns that it is
  Cloudflare's.

## Revisiting this decision

- After the first month of proposals on the real host: compare what was proposed with what the
  operator blocked, and tune the defaults in a dated amendment.
- When reading the firewall drop log is built, which is the honest "after".
- When the enforcer of ADR 0006 passes its validation.
- When the Networks tab shows networks that attack through both the logons and the web. On acceptance,
  the operator asked for both in one view. A network seen in both is a stronger signal than either alone.
  Amendment 8 gives the web its own list and its own rule; weighing the two together still needs an
  amendment, and the web still never reaches the engine (ADR 0011).
