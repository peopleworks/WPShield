# WPShield · Priorities for protection and threat detection

**Technical assessment, December 2026** · revision `4810700` · [Español](../es/prioridades-de-seguridad.md) · [AI analyst](ai-analyst-assessment.md) · [Inbound mail](inbound-mail-coverage.md)

Written from the repository: its documentation, its source and its tests. **It assessed no live server**, no effective
permission, no log, no backup and no real firewall rule, and it cannot say whether any host was compromised. The cases and
thresholds below are lab proposals. The [roadmap](../../ROADMAP.md) keeps its own approval criteria.

## Recommended direction

**Invest first in finding out whether someone got in, and what changed afterwards.** WPShield already tells many failed
attempts apart and recognizes requests no visitor sends. The next step is to connect a confirmed sign-in, a change on the host
and the evidence of each site, so that an investigation holds even when source addresses change or many visitors share one.

Before automation goes further, show that a proxy change or an incomplete log cannot lead to a wrong block. Automatic
blocking of host logons waits for the trials in [ADR 0016](adr/0016-automatic-blocking.md).

| Order | Risk addressed | Owner | Outcome required |
| --- | --- | --- | --- |
| P0 · First week | Losing the host or its backups | Operations | Administrative access that does not depend on Remote Desktop, and a restore tested in isolation. A private record of exposure and dependencies by site |
| P0 · Next release | Blocking many sites' visitors through a wrong attribution | Evidence and desktop | The two tests of section 2, and no automatic write under material uncertainty |
| P1 · First month | Missing a sign-in followed by persistence | Sensors and response | A local timeline of sign-ins, inventory changes and lost auditing, with references that can be checked |
| P1 · Second month | Missing a WordPress change behind ordinary traffic | IIS and site owners | Integrity and administrator comparisons, piloted on one lab site |
| P2 · Third month | A late alert, or one site starving another's inspection | Operations and gateway | A tested minimal external notification, an isolated load test and a recovery drill |

## 1. Current protection and first checks

The project is a **research preview**. The restriction on production traffic applies to the HTTP gateway, which listens on
loopback only in M1 and M2; public bindings stay in IIS. In collector-only mode the service observes without handling a
request. Blocks made from the desktop are real Windows Firewall rules and work on their own.
[First week](first-week.md) · [Threat model](../../THREAT_MODEL.md)

| Layer | What it establishes | What stays uncertain |
| --- | --- | --- |
| IIS and WordPress | The [W3C evaluator](../../src/WPShield.WebEvidence/WebRequestEvaluator.cs) shares the path rules with the gateway. `WEB-OBS-001` marks a PHP file that answered outside the expected entry points; `WEB-OBS-002` and `WEB-OBS-003` count POSTs to the login and XML-RPC endpoints | A 2xx does not prove that something malicious ran. A POST does not confirm a sign-in. Counters do not rebuild a session |
| Windows and SQL Server | The [collector](../../src/WPShield.SecurityMonitor/EvidenceCollector.cs) keeps each source of failures apart. The [engine](../../tests/WPShield.Evidence.Tests/DecisionEngineTests.cs) recognizes repetition, networks and many addresses aimed at one account. Only live failures feed `would-block` | Coverage per channel, and whether SQL Server [writes its failed logins](../../src/WPShield.Evidence/HostFacts/SqlLoginAudit.cs). Silence from an instance that writes nothing proves nothing |
| Host | [Host facts](host-facts.md) cover Remote Desktop sessions, inventory, IIS posture, ports and rules, and inventory changes produce events | Inventory is read every six hours and can miss a short-lived change. A port the firewall rules admit is not proven reachable from the Internet |
| Lab gateway | `Monitor`, the default, records and forwards. `Block` is chosen per site. Size and read-time bounds always apply | Body inspection covers the leading samples of multipart files. ZIP contents, JSON, XML-RPC and binary PUT bodies are outside it |
| Desktop | Confirmed blocks are real. The open, elevated desktop can refresh `WPShield web` every 15 minutes once the operator turns that on, and so can a scheduled task the operator creates, as SYSTEM, while the desktop is closed | The web rule covers TCP 80 and 443 for the whole host. Without the task, closing the desktop leaves the last rule in force. Only Task Scheduler sees how the task's runs ended. A simulated decision, a rule in place and a connection actually refused are three different facts |

### Operator checks

1. **Recovery.** Check administrative access that does not depend on Remote Desktop, and an encrypted backup kept off the
   host. Restore one site's files, database and configuration in isolation. Measure how long it takes and how old the
   restored data is, and agree the acceptable limits with the owner.
2. **Exposure and identity.** Review which networks need Remote Desktop, SMB and SQL Server. Prefer restricted administrative
   access and multifactor authentication, WordPress administrators included. Know each site's dependencies, owner and
   recovery path before a manual change.
3. **IIS isolation.** Read the [audit](audit.md) and the [application pool identities](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities).
   In a lab, check that pool A cannot change site B's code, writes only where it must and cannot run scripts from data
   folders. Test legitimate uploads and updates too.
4. **Maintenance.** Give Windows, PHP, WordPress, plugins and themes an owner each. Review versions, inactive components and
   the last update. Test updates on a copy first. Keep independent endpoint protection.

On an installation already validated, elevated and collecting, these read-only commands help the review. Check the age and
the gaps of every answer, and keep the output private.

```powershell
.\wpshield.exe host
.\wpshield.exe host ports
.\wpshield.exe host blocks
.\wpshield.exe attacks --range 24h
.\wpshield.exe web --range 24h
.\wpshield.exe decisions --range 7d
```

### Measuring the blocks in use

For 14 days, compare what each blocked source did before and after its block. Use the time the block was applied when it is
known; when only the first snapshot that shows a rule exists, mark that time as a boundary. Keep single addresses, /24, /64
and web list entries apart.

| Observation | Reading and action |
| --- | --- |
| The rule is there and nothing more is seen | Consistent with the block working. Check coverage first, and remember the source may simply have stopped |
| A covered source appears again | Compare the event and its time, port, protocol and profile. A Remote Desktop attempt is outside the web list's ports. Read [how blocks are read](adr/0014-analysis-and-proposals.md) before widening a range |
| A legitimate client loses access | Look at NAT, a proxy and the network scope first. Find the one rule, undo the smallest part, and check the client and the remaining controls |

Count **rules checked / rules reviewed**, **sources seen again within the rule's scope / blocked sources with enough
coverage** and **time to correct a wrong block**. Report too little evidence apart, and test prevention with test clients in a
lab, never by lifting a real block.

## 2. Keeping the web list from blocking the wrong address

The [list](../../src/WPShield.Evidence/Proposals/WebBlockList.cs) asks, by default, for two distinct site-and-path pairs over
seven days, each refused by a rule on its own. The [desktop](../../src/WPShield.Desktop/FirewallBlocker.WebRule.cs) checks
again before it writes, stops at 200 new addresses per cycle and reads the rule back. Keep those safeguards and the
exclusions of the allow-list, this host and open Remote Desktop sessions.

### A. A site moves behind a proxy

**Confirmed in code.** The sensor marks each finding as proxied when it writes it, from `http.proxied_sites` at that moment,
and the list counts only findings not marked. Nothing marks the older rows again. A site added to the setting late still lets
its earlier findings count for the list's whole window, and the proxy's address could be listed: every visitor coming through
it would lose every site.

**Fixed** ([ADR 0014, amendment 10](adr/0014-analysis-and-proposals.md)). The list leaves out every site that is behind a
proxy now, by the sensor's mark or by the setting read when the list is built, earlier requests included, and the other
sites' evidence still counts. The confirmation that turns the automatic refresh on shows such a site as never counting, and
the tab, the command line and the analyst say how many sites were left out. A site taken out of the setting keeps its marked
requests out, the safe direction.

### B. One site stops reporting while another goes on

**By design today.** A refresh goes ahead when any site's log was read in the last 15 minutes. An older gap does not stop it,
on purpose: the worst it does is let an address age out and reopen the sites to it. A site whose log stopped cannot add a new
address either.

**Proposal.** Show each contributing site's last reading. Keep the rule as it is when a change depends on a source that cannot
be read now, a truncated scan or an uncertain attribution, and say what needs a look. Test a current site A, a site B that
falls behind and recovers, a truncated scan and an empty list with the [in-memory firewall](../../tests/WPShield.Desktop.Tests/FakeFirewall.cs).

## 3. Detections worth adding

Prefer signals that change what the operator does next. The windows below are first guesses, to be calibrated per service and
site in `Monitor`. **None of these correlations would feed the decision engine or the web list.**

| Case | Minimum evidence and first criterion | Checks and false positives |
| --- | --- | --- |
| A Remote Desktop sign-in after failures | **Built in part** ([ADR 0013, amendment 3](adr/0013-host-facts-and-the-command-center.md#amendment-3---a-remote-desktop-logon-after-failures-2026-12-16-requested-by-pedro-hernández)): five failed Windows logons from the same address in the 24 hours before a LocalSessionManager logon or reconnection. Still open: the account, and a [type 10 event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624), which WPShield does not store | Confirm with the owner through another channel. A mistyped password or a shared network explain it too. Type 3 alone does not identify Remote Desktop |
| A SQL Server login after unusual activity | Start from the [per-instance auditing reader](../../src/WPShield.SecurityMonitor/SqlLoginAuditReader.cs) and correlate only inside one instance | The failure feed mixes instances. Never pair a Windows and a SQL Server identity by name |
| An unexpected WordPress change | Compare an approved manifest with local hashes of core, plugins, themes and configuration. Escalate a change and a `WEB-OBS-001` on the same site and file within 30 minutes | A legitimate update explains it. Without a reliable path-to-file mapping, keep the facts apart |
| Persistence in WordPress | Compare new administrators, role changes, plugin activations and changes to critical options, through an authorized per-site summary | Confirm against approved changes. A component inside a compromised site can report incompletely. Keep database credentials out of WPShield |
| Persistence in Windows | After an unexpected sign-in, look for a new member of Administrators, a changed service or a changed task | Correlate by session when possible; a match by time alone is labelled as such |
| Lost visibility | Alert when the [Security log is cleared (event 1102)](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102), when SQL Server stops writing failed logins, or after two failed reads of an expected source | Tell maintenance, permissions and retention from tampering. Show the last success, the period lost and the remedy |

**Sensors, in stages.** An integrity reader against a clean reference kept off the host, read-only, bounded and decided by
its own ADR, never assuming the first reading is clean. Process telemetry from [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
where it already runs, without arguments or full XML. An external health alert that notices when the collector itself
stops, sending only purpose-built summaries.

## 4. Conditions for extending protection

1. **Capacity per site.** The [multipart limit](../../src/WPShield.Gateway/ConcurrentInspectionLimiter.cs) is shared by every
   site. Reserve a share per site under the global ceiling, with no queue and no disk, and test that a flood on site A leaves
   site B its share.
2. **HTTP policies.** Measure login, XML-RPC, REST, AJAX and uploads apart with the [rate limiter](../../src/WPShield.Gateway/RequestRateLimiter.cs),
   including clients behind NAT. Any in-memory archive inspection bounds depth, entries, expansion and time, and reports what
   it could not read.
3. **Data and analyst.** Keep the single writer, bounded events and parameterized queries of [ADR 0007](adr/0007-local-evidence-store.md).
   Each new signal reaches the [analyst](analyst.md) in the same delivery, read-only, with its disclosure updated.
4. **Distribution.** Finish M6: signed releases, an inventory of components and verifiable provenance.
5. **Rollback.** Nothing here authorizes an automatic change to IIS, DNS, certificates, the firewall, a Windows service or a
   public port beyond the confirmed exceptions that already exist. If IIS forwards to the gateway, the bypass is the site's
   rewrite rule, never stopping the service.

## 5. Acceptance criteria for a pilot

| Measure | How | Condition to go on |
| --- | --- | --- |
| Useful coverage | Minutes with valid data / expected minutes, per source and site | Every injected outage shows as a gap. No unknown period reads as quiet |
| Detection quality | Detected / seeded cases; confirmed / reviewed alerts; delay to alert and to review | Each case exercised with a positive, legitimate activity and a missing source. No invented attribution |
| Collateral impact | Additions, removals, reviews and legitimate users affected, per rule | No legitimate control client blocked and no write with a failed safeguard. One case stops the expansion |
| Recovery and privacy | Simulated outage, restore, rollback and channel loss; synthetic markers searched in every output | Administrative access kept, recovery within the agreed limits, no marker leaked |

Review the pilot with the owners after two weeks of usable data. Public activation still depends on M1.3 and M7.

**Validation of the reviewed revision.** Restore and Release build with no warning, formatting clean, 4,062 tests passing
and the three that write to a real firewall skipped locally. The detections and tests proposed here are not built yet.
