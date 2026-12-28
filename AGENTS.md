# WPShield Agent Instructions

WPShield is an open-source defensive security gateway for WordPress sites hosted on Windows Server and IIS.

## Required workflow

Before modifying code:

1. Read `README.md`, `ROADMAP.md`, `THREAT_MODEL.md`, `SECURITY.md`, this file, and the scoped
   instructions under `.github/instructions/` that match the paths you are about to touch, plus the
   relevant source and tests. `ROADMAP.md` is the published plan and wins wherever the working plan
   in `docs/es/plan-de-desarrollo.md` disagrees with it.
2. Inspect git status without discarding existing work.
3. State the proposed implementation plan.
4. Make the smallest cohesive change.
5. Run restore, build, and tests.
6. Add tests for new behavior.
7. Update English and Spanish documentation.
8. Show changed files and validation results.
9. Do not commit or push unless explicitly requested.

## Safety requirements

- Implement defensive functionality only.
- Keep `Monitor` as the default protection mode.
- Never expose the gateway publicly during M1 or M2.
- **Never change infrastructure the operator did not name, and never as a side effect of asking a
  different question.** A verb may change IIS only for a single site named on the command line, only
  for changes that are individually reversible, and only when it verifies the result and reverts on
  failure. Server-wide settings, certificates, DNS, firewall rules, and any service other than
  WPShield stay manual. See [ADR 0005](docs/en/adr/0005-putting-wpshield-in-the-path.md).

  This replaces "never modify IIS, certificates, DNS, firewall rules, or Windows services
  automatically", which was already not literally true: `wpshield install` creates the WPShield
  service, sets its identity and rewrites two directories' ACLs, and always did. What the old line
  was protecting was never the list - it was the sixty-five other applications on a shared host.

  **One exception for firewall rules, and only from the desktop**
  ([ADR 0015](docs/en/adr/0015-blocking-from-the-desktop.md)): the operator picks an address, a /24 or a
  /64 and confirms it, and WPShield creates or removes the one inbound block rule named after it, in group
  `WPShield`. It never edits a rule, so a block rule can never be left without an address and block
  everybody. It checks the allow-list, this host and open Remote Desktop sessions live, when the
  confirmation opens and again when it is confirmed, and refuses when one cannot be read. It reads the rule
  back and removes it unless it is exactly the one asked for. How many rules WPShield can keep to mark its
  tables never refuses a block (amendment 2). Only `FirewallRules.cs` in the desktop writes, and a test fails
  if the service, the CLI, the MCP server or the analyst ever names it. No test writes to the firewall of a
  developer's computer or a server.

  **The same exception covers one list** (ADR 0015, amendment 1): on a confirmation that shows who enters and
  who leaves, the desktop replaces `WPShield web`, inbound TCP 80 and 443 only, with the web block list.
  Windows keeps an empty address list as "everybody", so the rule is never refilled: the new one is built and
  checked outside the policy, then the old one is removed, and the new one is added and read back. A failure
  leaves the sites open or the earlier list back. Never reorder those steps, and never write an unchecked list.

  **One confirmation can turn on the refresh of that list, and only of that list** ([ADR 0016](docs/en/adr/0016-automatic-blocking.md),
  stage 1): the open desktop then applies it every 15 minutes with the same code, and so does one run of
  `WPShield.Desktop.exe --refresh-web-list` from a scheduled task as SYSTEM (amendment 1). The operator creates that task by
  hand from the line the confirmation shows; WPShield never creates, changes or removes a task, and a scan says so. The line
  is shown, and every run goes on, only when nobody but administrators can change the program, its folder and every folder
  above it, read by SID; the run decides before WPF starts and answers with an exit code. Nobody is looking, so whatever the
  confirmation would show as a warning writes nothing instead: an unreadable fact, a rule that is missing or was changed
  by hand, no log being read, more than 200 new addresses. `proposals.web_auto` is turned on only by that confirmation
  (`SettingDefinition.Confirmation`) and off from anywhere. The refresher is handed one function, never the writer, and only
  `App` and the scheduled run's entry point start it: no window, test or tool may make one. On is not working: only the
  command center says that the open desktop's refresh works, and only Task Scheduler's last result says how the task's last
  run ended; WPShield stores nothing about it.
- **One channel leaves the server, and it carries a bare signal** ([ADR 0017](docs/en/adr/0017-a-bare-signal-by-mail.md)).
  `wpshield notify` mails kinds, counts and UTC times through the operator's own mail server, from a scheduled task as
  SYSTEM that the operator creates from the line `notify task` prints, only over a folder nobody but administrators can
  change. A mail never carries an address, an account, a host or site name, a path, a rule, a weakness, the analyst's
  review or a link, and its headers never name the computer; a test seeds markers in the store and searches the mail. It
  sends and never reads: nothing that arrives is an order, and no reply reader or chat bot joins it without a decision of
  its own. TLS only - 465 from the first byte, otherwise STARTTLS or refused before the password - with the certificate
  checked, revocation included, and never skipped. The password lives only in `%ProgramData%\WPShield\notify`, encrypted
  for the machine in a folder replaced to SYSTEM and Administrators: every run checks that nobody else can read or change
  it before reading, setup never takes over a link or a folder somebody else made, and it is never a setting, never in the
  store, never an argument and never logged. Only `Notify/MailSender.cs` names the mail client and only
  `Notify/MailVault.cs` names DPAPI, and a test says so. At most 4 mails an hour and 24 a day; a signal the limit holds back
  is late, never lost. A mail that stops looks like a quiet day in the mailbox, so the command center says whether it is
  leaving (amendment 2), from the runs' own memory: never decrypt the password to answer that, and never show "could not look"
  as "not set up". No test sends a mail: loopback fakes and `.example` addresses only.
- Never log credentials, cookies, authorization headers, nonces, tokens, full query strings, or complete request bodies.
- Reject unknown hosts; do not configure a default backend.
- Remove the whole untrusted forwarding set, not only `X-Forwarded-For`, `-Proto` and `-Host`. It
  also includes `Forwarded`, every other `X-Forwarded-*` variant, the client-address family
  (`X-Real-IP`, `X-Client-IP`, `X-Cluster-Client-IP`, `True-Client-IP`, `CF-Connecting-IP`,
  `Fastly-Client-IP`, `X-Azure-*`) and the path-override headers `X-Original-URL` and
  `X-Rewrite-URL`, which are authentication-bypass vectors against IIS URL Rewrite.
- **`Gateway:TrustedProxies` narrows that rule and must never widen it.** Trust is granted to a peer
  address, never to a header, and it unlocks exactly two headers: `X-Forwarded-For` and
  `X-Forwarded-Proto`. Everything else in the set above stays stripped from every peer, trusted
  included — `X-Original-URL` does not become legitimate because a proxy presented it. The default
  is an empty list, which reproduces the strip-everything behaviour exactly, so an operator who
  never configures it is never less safe than before. Exact IP addresses only: a CIDR range is
  refused rather than unimplemented, because these entries decide whose headers become authoritative
  and a range written one bit too wide hands that authority to strangers.
- **The rightmost `X-Forwarded-For` entry wins, and entries that are themselves trusted proxies are
  never skipped.** A proxy appends the address it actually saw, so the rightmost entry is the only
  one the trusted hop wrote and everything left of it is client-supplied. The conventional
  right-to-left walk that skips trusted entries is precisely the spoof: a client appends a
  trusted-looking address to its own chain, the skip steps over it, and the attacker pins the
  resolved client to any value it likes. WPShield's supported topology has exactly one proxy hop, so
  there is never a legitimate trusted entry to skip.
- **Resolve the client once, at the top of the pipeline, and read that answer everywhere.** Log
  lines, refusal evidence and the forwarded headers must come from the same `ResolvedClient`. Two
  components that each resolve the client will eventually disagree, and a security tool whose
  evidence contradicts what it forwarded is worse than one that resolves badly but consistently.
- **A resolved scheme is a canonical literal, never the received bytes.** `X-Forwarded-Proto`
  resolves to exactly `http` or `https` or to nothing at all; echoing the client's text back into the
  header WordPress reads would forward attacker-controlled bytes into `$_SERVER` even after the
  comparison succeeded.
- **On the way back the gateway changes one header of one answer** (ADR 0001, amendment 3). IIS writes
  the redirect that adds a folder's slash with the private connection's scheme; `CourtesyRedirect`
  gives it the resolved https back, and only when it is a 3xx whose single `Location` is `http://`, the
  request's own `Host` and the request's own path with the slash added. Never widen it to every
  redirect to `http://`: one the site writes may be deliberate, which is why ARR's rewriting is off,
  and `gateway-in-path.ps1` checks that it leaves as written.
- **The rewrite rule decides who is already inspected by the connection, never by a header** (ADR 0001, amendment 1). IIS
  evaluates it before the gateway sees the request, so whatever header it trusts, any visitor can send. The gateway refuses
  a request that arrives with its own header with a 508, in every mode: a fuse, not the guard. `wpshield enable` rehearses on
  the private port before it writes the rule, asks every public address afterwards and tries a forged header. It refuses a site
  whose IP restriction would lock out the addresses it allows, or whose limit per address every visitor would share: behind
  WPShield IIS sees 127.0.0.1 (amendment 2). A change to the
  rule, the writer or the probe is proved by `.github/scripts/gateway-in-path.ps1`, which runs on a disposable server only.
- Never commit real hostnames, internal ports, or deployment topology. Use RFC 2606 `.example`
  placeholders; operator values belong in the gitignored `appsettings.Local.json`.
- Configuration must never appear to reload when it does not.
- Do not store suspicious uploads on disk.
- Do not create weaponized webshell samples. Use harmless synthetic markers in tests.
- Keep management and health interfaces restricted to loopback unless a later milestone explicitly designs authenticated access.

## Engineering standards

- Target .NET 10.
- Enable nullable reference types and treat warnings as errors.
- Use central package management.
- Keep `WPShield.Core` independent from ASP.NET Core and YARP where possible.
- Preserve explainable rule results and stable, untranslated rule IDs.
- **Never match a rule against a raw request path either.** Use `InspectionContext.NormalizedPath`,
  which lowercases (Windows paths are case-insensitive), treats a backslash as a separator (IIS does),
  resolves traversal and empty segments, strips NTFS alternate data stream suffixes, control
  characters and the trailing dots and spaces Windows removes at open time, and bounds both the
  segment count and the segment length. Report the normalized value as evidence, never the raw target:
  a raw path can carry control characters and ANSI escapes straight into a terminal or a log viewer.
- **Check every path segment, not only the last one, and every extension position within a segment.**
  With `cgi.fix_pathinfo` enabled — the default on many Windows PHP-FastCGI installations —
  `/uploads/shell.php/logo.jpg` executes `shell.php`, so a rule that reads the final segment sees an
  image. This is the same invariant the upload rules already follow for extension segments, applied
  one level up.
- **Evaluate the second path view.** Some IIS URL Rewrite chains percent-decode a second time, so
  `%252e%252e%252f` reaches the gateway looking inert and becomes traversal after WPShield has stopped
  looking. `NormalizedRequestPath` builds that view when — and only when — one more decode changes the
  path, and rules take the first result across views. Removing it reopens a real bypass, for the same
  reason removing WordPress's filename view reopened `web.con{f}ig`.
- **A request-path rule scoring 100 must be narrow enough that the score cannot be wrong.**
  `WP-PATH-001` and `WP-PATH-002` block alone because they fire only where a script cannot have a
  legitimate HTTP caller. `assets`, `css`, `js`, `media` and `vendor` are excluded from the asset
  directory list on purpose — older plugins really do serve generated CSS and JS from PHP — and adding
  a name for which that sentence stops being true makes the score wrong, not the list longer.
  `IIS-PATH-003` blocks alone only with its three signs together: a cookieless segment, a quote, and a control character, a line
  separator or code.
  Never key it on a tool's marker.
- **An exposure rule matches a shape, never a scanner's list of paths.** A `.env` segment in any
  position, a `.git` folder anywhere: measured against real logs, a list taken from a scanner
  catalogue missed most of the probes, because scanners walk every folder name they can guess. Score
  by whether the shape can have a legitimate caller, never by how often it was seen - which is why
  `NET-PATH-001` (Blazor WebAssembly loads `appsettings.json` by design), `EXPOSE-PATH-005` and
  `PHP-PATH-002` observe at 30. `/admin`, `/login`, `/dashboard` and `/signin` are deliberately not
  rules: each is a real route on real sites, and a test asserts they score zero.
- **Every shipped rule must be a rule the gateway runs.** `RuleRegistrationTests` compares the
  registered rules with the ones the packages contain; a new rule fails it until it is registered.
- **Path rules implement `IRequestPathRule`, never `IInspectionRule`.** The separation is what keeps a
  path rule out of the per-file pass, where it would be evaluated once per uploaded file and
  contribute its score several times for one path, and keeps an upload rule from being asked to decide
  with no sample.
- Never match a rule against a raw client-supplied file name. Use `InspectionContext.NormalizedFile`,
  which strips control characters, directory prefixes, NTFS alternate data stream suffixes, and the
  trailing dots and spaces Windows removes on write. Check every extension segment, not only the
  last one, and report the normalized name as evidence rather than the raw one.
- Treat IIS-executable artifacts as dangerous as PHP. A `web.config` upload is remote code execution
  on IIS, and `.aspx`, `.ashx`, `.asmx` and `.ascx` run as the application pool identity.
- Do not assume WordPress sanitizes upload names. The vulnerable plugin endpoints that cause upload
  incidents are exactly the ones that never call `sanitize_file_name()`.
- Use cancellation tokens for asynchronous I/O.
- Bound every request size, stream, sample, buffer, section count, and timeout.
- **Never write a request body to disk.** Buffering in memory is bounded by
  `Gateway:MaximumRequestBytes`, applies only to `multipart/form-data` bodies, and exists because
  Block mode has to decide before forwarding — a network stream cannot be read twice, so the choice
  is between a bounded buffer and having no Block mode for uploads at all. Keep disk-freedom
  *structural*: the buffer type references no file API, so there is no disk path to prove
  unreachable. Do not reintroduce `FileBufferingReadStream` or any type whose spill-to-disk is
  disabled by a threshold value — a guarantee a future edit can undo by changing one number is not
  this guarantee.
- **Non-multipart traffic must never pay the buffering cost.** A request that is not multipart, or
  whose site is `Disabled`, or which arrives while inspection is switched off, must keep streaming
  straight through with no body held. Ordinary WordPress page traffic must not start paying for
  uploads it does not contain.
- **A reader limit breach must fail in the safe direction.** Exceeding a file, field, header,
  boundary or name limit, and failing to parse a body that declared `multipart/form-data`, are
  findings — never a silent forward. "The reader gave up" must never become "the reader waved it
  through", or an attacker buys an uninspected forward by prefixing a payload with dummy parts.
  Monitor forwards and warns; Block refuses.
- **Inspection evidence uses the normalized name only.** Never the raw file name, the field name,
  the sample, or a header value. Evidence is rendered into log lines, and a raw name can carry
  control characters, ANSI escapes and newlines straight into a log consumer or a terminal.
- Add unit tests and appropriate integration tests.
- Use English for code identifiers and localize user-facing messages.
- Preserve multi-site isolation.
- `WPShield.Abstractions`, `WPShield.Core`, `WPShield.Rules.Windows`, `WPShield.Rules.WordPress`,
  `WPShield.Evidence` and `WPShield.WebEvidence` must stay free of ASP.NET Core, YARP, IIS and Windows-only
  dependencies. The Linux CI leg builds and tests exactly those six so the claim is falsifiable rather than
  asserted. The IIS log sensor reads W3C files; which sites exist is read from IIS by the CLI and handed in. `Rules.Windows` names the
  attack surface its rules understand, not a platform it depends on - which is precisely why it is
  on this list.
- **The rule packages layer one way: `Rules.WordPress` references `Rules.Windows`, never the reverse.**
  A rule goes in `Rules.WordPress` only if it needs WordPress knowledge to decide; everything about
  the Windows and IIS hosting surface goes in `Rules.Windows`. A test that measures the two
  together - aggregate scoring, the ordinary-traffic corpus - lives in the WordPress test project,
  the only layer that sees both. ADR 0004, exit condition 1.

## Evidence store

`WPShield.Evidence` is the local SQLite store that ADR 0007 decides
([docs/en/adr/0007-local-evidence-store.md](docs/en/adr/0007-local-evidence-store.md)). It is what the
desktop, the CLI and a future MCP server answer from, so these rules protect every answer.

- **One writer for evidence at a time: the WPShield service.** `wpshield evidence collect` runs the
  same collector in the foreground for validation, and refuses unless the service is stopped. Readers
  open the store read-only. Settings are the one exception: an elevated operator tool may write them
  through `EvidenceSettings`, never a reader. `wpshield settings set`, the desktop's elevated
  **Settings** window and the Attacks view's **Label…** and **Allow…** actions are such tools; all open the store through `EvidenceAccess.OpenForSettings`,
  which never creates the file, and only for the length of one change.
- **The web block list never holds an address of Cloudflare's network** (ADR 0014, amendment 11). `WebBlockQueries` refuses it
  itself, from the copy in `CloudflareRanges`; nothing fetches those ranges. Never infer that a site is behind Cloudflare from
  stored addresses: the store keeps the suspicious ones, not every visitor's.
- **The writer never creates the directory.** `wpshield install` creates it with replaced permissions
  (SYSTEM, Administrators, the service SID, by SID); a directory created by the writer would inherit
  `ProgramData`, which every local user can read.
- **History, never the source of a block.** Nothing restores blocks from `decisions` or feeds stored
  history to the decision engine at start. ADR 0006's process-lifetime guarantee depends on it. The one exception is
  outside the engine: the web block list is built from the stored findings of the last `proposals.web_days`, and the
  desktop can apply it by itself (ADR 0016, stage 1).
- **Never stored: request bodies, query strings, cookies, authorization headers, nonces, tokens,
  passwords, file contents.** No public entry point of the assembly accepts a `Stream` or raw bytes, and
  a test enforces it. Account names, subjects and event details are attacker-chosen text: cleaned with
  `EvidenceText.Clean` and bounded before they are written.
- **Readers ask through `EvidenceQueries` only:** fixed, parameterised SQL with bounded results. No
  reader accepts free SQL, and no MCP tool may pass one through.
- **Everything is bounded and every gap is recorded.** Row and age bounds per table, a file-size
  bound, pruning that keeps aggregates, and `coverage` intervals so a view draws "no data" where the
  collector did not run. A quiet period and an unrecorded one must never look alike.
- **Settings come from the catalog.** A new setting is a `SettingCatalog` entry with a type, bounds and
  its effect (`NextUse` or `NextStart`); unknown keys are refused and every change is audited in
  `settings_history`. A label describes an address; it never allows or blocks one.
- **`wpshield audit` is the second exception, for one row.** After a complete run it records its posture
  summary - finding IDs, severities and counts, never names - as one `iis_posture` snapshot, through
  `EvidenceAccess.OpenForSettings`. An incomplete run is never recorded: it would replace a real reading
  with "nobody could look".
  The audit puts a site's name in some IDs and titles, so findings reach a snapshot only through `PostureFindings.Nameless`, and
  the reader cleans older rows with it. `PostureVerdict` is the one answer to "how is IIS": no surface colors or sums up the
  posture by itself (ADR 0013, amendment 4).
- **New kinds of evidence go to `events`** with a lowercase kind and a bounded JSON detail. A dedicated
  table is added only when a query needs it, with a migration that bumps `EvidenceStore.SchemaVersion`.
  **A migration is additive:** a store written by an earlier build keeps every row, and a test builds the
  earlier schema literally and opens it with the new code. Schema 2 added the `web_*` tables of ADR 0011.
- **The IIS log sensor (ADR 0011) never reads the query string, the referer or the user name of a
  request.** Those W3C columns are skipped by position before any string exists for them, and a test
  puts markers in them and searches the database files, the log output and every reader answer. Only
  the normalized path is stored, never the logged stem. **A failing request outside the findings leaves a
  `RoutePattern`, never a path** (amendment 3): an allow-list of what may stay, with every other segment
  replaced. Never turn it into a list of what to remove, and never store the route of a request that
  succeeded. A name or a letters-only code still reads like a word: say so wherever routes are described. A reader shows such counts as minimums, with what they leave out. Schema 4 added its tables. Its observations (`WEB-OBS-*`) are evidence
  only: no score, never a rule, and nothing from web evidence reaches the decision engine until an
  amendment to ADR 0009 says so.
- **The SQL Server sensor (ADR 0009, amendment 3) never stores the reason text of an 18456.** SQL
  Server writes the database the client asked for into it; only an exact English phrase becomes a
  code. It reads logins from the network only, never one from the host itself, and records its own
  coverage (`sql-logons`): a failure to read the Application log is SQL Server's gap and never stops
  Windows logon collection, and no reader may let the Windows collector's coverage vouch for it. A
  SQL Server login is never paired with a Windows record, and in the engine an account belongs to its
  service while an address adds up across both.
  **Reading the log whole proves nothing about an instance that writes nothing to it:** no reader calls an
  empty list of SQL Server logins quiet unless `SqlAuditState.Vouches` (ADR 0013, amendment 2). WPShield
  reads that setting and never changes it, and an instance's name never leaves the host.
- **The gateway and the sensor run one rule catalog,** `RequestPathRuleCatalog`. A path rule is added
  there, once; both registration tests compare it with the rules the packages contain.
- **Host facts (ADR 0013) are snapshots the collector takes; their readers never trigger a live read.**
  `wpshield host --live` reads them from the host directly. `wpshield proposals` and the desktop's Web block
  list read the firewall rules and Remote Desktop sessions live, only when a person asks (the tab on opening
  and on Refresh, never on the live tick). All of them write nothing. The desktop's two block confirmations
  read the same two live, and so does the automatic refresh of the web list, every 15 minutes while it is on; they are the
  only readers whose answer leads to a write (ADR 0015 and 0016). The web confirmation also reads, when it opens, the
  scheduled task and the permissions of the program's folder, and writes neither. `wpshield notify run` reads the same task
  and its program's folder live every 15 minutes, and opens the store read-only (ADR 0017); its only write is its own
  memory in the notify folder. The MCP tools and the analyst never
  read the host live: they answer from what the store holds. Schema 3 added the `host_*` tables.
  Every fact carries its status, and anything but `ok` names a reason and a remedy: unknown is never shown
  as none. Reads run in the background within a time budget; nothing they read reaches the decision engine.
- **The inventory never stores a command line's arguments, a password, a description or a full name.**
  Arguments become flags (`has-arguments`, `encoded-command`, `contains-url`, `user-writable-path`) and are
  dropped. Local full names are compared in memory with attempted account names, and only the count of
  matches is stored. A test searches the database files and the log output for a full name.
- **An exposure verdict is "by the Windows Firewall rules", never "reachable"**, and it leans open when
  unsure. Other WFP filters decide too; the label says where the verdict comes from.
- **Which IIS sites are being read is one answer, `WebSiteWatch`.** No reader counts `web_sites` rows by itself: a site removed
  from IIS keeps its row, a site with no requests yet has no log, and without a current sensor the count is unknown, never
  zero. A command offered for a refused folder carries site IDs only, never a stored name or path.
- **The host's own names leave only behind `mcp.host_details`.** The MCP host tools (and so the analyst)
  return site, pool, account, service and task names, host names, paths, local addresses and RDP source
  addresses as `withheld` unless that setting is true, and under `untrusted` when it is. It is separate
  from `mcp.detailed_records` on purpose, frozen when the server starts, and never reused for evidence
  detail. The analyst's strict-schema budget is full (24 optional parameters, 20 tools): a new tool or
  optional parameter must make room, and `McpAnalystToolsTests` says so. A required parameter costs none:
  `McpAnalystTools.AskedAlways` offers one with a value that stands for the MCP default.
- **Every feature reaches the analyst in the same PR.** Extend an existing answer, because the tool budget
  is full; add a guided question when the feature is something to ask about, and name in the provider
  disclosure anything new that leaves. The analyst answers from the store and never writes a command the
  operator runs. ADR 0014, amendment 9, is the worked example. **One exception: whether the mail is leaving**
  ([ADR 0017](docs/en/adr/0017-a-bare-signal-by-mail.md), amendment 2). It is read from the notify folder, which only
  SYSTEM and Administrators can open, and never from the store, so the analyst cannot answer it and only the command
  center says it. Do not copy it into the store to close the gap: the mail's settings and its health stay out of it.

## Operator scripts

Everything under `scripts/` is run by a person, once, on a server that is usually having a bad day.
That is a different failure budget from code that runs under a test suite, and these rules follow
from it. `scripts/Test-WPShieldScripts.ps1` enforces them in CI; run it before changing anything
there.

- **Pure ASCII, no exceptions.** Windows PowerShell 5.1 reads a `.ps1` without a byte order mark as
  ANSI, so a UTF-8 em dash arrives as two characters — one of which is a typographic quote that
  PowerShell treats as a string delimiter. Quote parity then breaks silently and the parser reports
  an error a hundred lines further down, in code that is correct. This has already shipped a script
  that would not run. Write English prose in these files and keep the accented text in `docs/es/`.
- **Target Windows PowerShell 5.1**, and verify against it, not only against PowerShell 7. 5.1 is
  what a Windows Server host has before anything is installed on it, and the host being triaged is
  not a host to install things on. PowerShell 7 accepting a script is not evidence 5.1 will.
- **`Invoke-WPShieldTriage.ps1` and `wpshield preflight` read and report. They never
  repair.** No deletion, no quarantine, no rename, no move, no IIS setting, no binding, no rewrite
  rule, no ACL, no service or firewall change, and the triage tool never executes a file it finds.
  Deleting a webshell before understanding how it arrived destroys the evidence and leaves the way
  in; changing an IIS setting on a server running other people's applications must never be a side
  effect of asking a question. The only write either makes is its own report, through a single
  `StreamWriter`, and every `[System.IO.File]::Open` asks for read access only. **Preflight prints
  the suggested configuration; it does not write it.**
- **`wpshield audit` reads and reports on the same terms, and never reads a password.** It names
  the fix for a pool running as an administrator, a site folder anyone can write, PHP mapped for
  every site or a catch-all site over the others, and every remedy is a change made by hand, one
  pool or one site at a time. A pool that runs as a named account keeps the password beside the
  account name in the IIS configuration; the audit reads the name and never the password, its data
  has no field for one, and a test scans its source for any read of the attribute. Its documentation describes these weaknesses in general
  terms and never as the state of a named server: a public repository must not publish the open
  weaknesses of a host that still has them. Its one write is to WPShield, never to the server: a posture
  summary in WPShield's own evidence store (ADR 0013), which its last line reports. A run seen from one
  site (`--site`, and the report `wpshield setup` ends with) records nothing: one site is not the server's
  posture, and a clean one must never make a critical server read clear (amendment 6). The Windows settings
  it judges (ADR 0013, amendment 5) come from the registry opened for reading only, and a test scans its
  source for any registry write; a value that is not set is judged only by a documented default of the
  running build, and anything else is unknown, never a pass.
- **A preflight blocker carries a remedy, and the absence of a finding is never rendered as a
  finding.** When IIS cannot be read, say so as a blocker rather than printing an empty site list:
  on a readiness check "there are no sites" and "nobody could look" must not look alike, because the
  first invites the operator to continue. For the same reason, an unelevated run is itself a
  blocker — without elevation every check answers optimistically, which is the worst direction for
  this question.
- **`ARR proxy enabled`, `ARR preserveHostHeader` and `reverseRewriteHostInResponseHeaders` are checked, and all default to the value that breaks the design.** With the proxy off, the rewrite rule 404s every request with nothing in the
  log; without the host header, WPShield's Host-based site resolution fails closed and the whole
  site answers 421; with redirects rewritten, one to another scheme or name goes round in circles. All fail on the live site at the moment the
  rule is enabled. Do not remove
  these checks, and do not soften them to warnings.
- **The JSON escaper is duplicated across the single-file tools on purpose.** Each has to run alone
  on a server where nothing may be installed and the only transport may be a chat window; a shared
  module is two files that must travel together and one that fails obscurely when it does not.
  `Test-WPShieldScripts.ps1` exercises every copy against the same cases, which is what keeps the
  duplication honest. Do not consolidate them into a module without replacing that guarantee.
- **Do not invoke a command through a variable, and do not use `Invoke-Expression`, in any script
  here.** The read-only guarantee is enforced by an inventory of write-capable constructs, and a
  command whose name is computed at runtime escapes that inventory. This is weaker than the
  gateway's structural disk-freedom proof, which is why the two constructs that would make it
  meaningless are banned outright rather than merely discouraged. Do not describe the guard as a
  proof.
- **A triage report carries no file contents and nothing outside printable ASCII.** Reports are
  written to be attached to a support thread or a public issue: one that reproduced the payload
  would distribute the webshell to everyone who read it, and a file name recovered from a
  compromised host can carry a control character or an ANSI escape sequence into a terminal, a log
  viewer or a browser. Marker names, sizes, hashes and timestamps identify a file without
  republishing it. This is the same reasoning as the gateway's evidence rule, applied to output that
  travels further.
- **Findings use the gateway's log envelope** — `timestamp`, `level`, `category`, `message`, `state`,
  with the same timestamp format — so a forensic report and a gateway log are read by one parser and
  correlate on the same field names. Do not invent a second evidence format.
- **The triage tool's copies of the gateway's rule vocabulary must match the C# sources.** It has
  copies because it must run where there is no .NET runtime and no build of WPShield. A drifted copy
  does not fail loudly: it reports coverage the gateway does not have, which is worse than reporting
  nothing. The lists are compared entry by entry in CI, including the deliberate exclusions from the
  asset list.
- **No script here writes to the IIS configuration.** Not a binding, not a rewrite rule, not a proxy
  setting, not an application pool. Those changes take a live site down, they need a person looking
  at the site while they happen, and on a shared host they affect applications that have nothing to
  do with WPShield. The IIS steps are documented as manual and they stay manual.
  `Test-WPShieldScripts.ps1` bans the writing cmdlets outright; the reading ones stay allowed,
  because preflight and uninstall have to be able to ask what IIS is configured to do.
- **A service-mutating cmdlet binds its name to the script's own constant, never to a literal.** The
  failure this prevents is `Stop-Service 'W3SVC'` in an installer that runs on a host carrying sixty
  applications. `wpshield install` may create, configure, start and stop exactly one service,
  and it is the one named in `$script:ServiceName`.
- **The service runs as the virtual account `NT SERVICE\WPShield`.** No password is stored anywhere,
  there is no account to manage, and the identity can be named in an ACL. It gets read and execute
  on the program files - a gateway able to overwrite its own executable is a persistence mechanism
  waiting for a bug - and modify on the log directory. Nothing else, and never `LocalSystem`.
- **Restricting a directory replaces its permissions; it never adds to them.** Disable inheritance
  and *discard* the inherited entries rather than copying them, because copying keeps exactly the
  broad access being removed. Grant by well-known SID, never by name: `BUILTIN\Administrators` is
  `BUILTIN\Administradores` on a Spanish Windows, and granting by name there silently grants nothing.
- **An install step that can fail on its own must not abort one that has already half-completed.**
  Setting a directory owner needs a privilege that writing its permissions does not; failing there
  stopped the install after the files were copied and the service was registered. Order the steps so
  the ones that can fail come first, and make best-effort hardening report rather than throw.
- **The bypass is the rewrite rule, not the service, and every document that mentions rollback must
  say so.** Once IIS forwards to the gateway, stopping the service does not bypass WPShield - it
  takes the site down, because IIS keeps forwarding to a port with nothing behind it. An uninstaller
  must refuse to run while a WPShield rewrite rule is still enabled, and must refuse equally when it
  cannot read IIS at all: "nobody could look" is not "there is nothing there", and on an uninstall
  that difference decides whether a live site stays up.
- **Keep the logs on uninstall unless explicitly told otherwise.** An uninstall during an incident is
  the worst moment to delete the record of what the gateway saw.
- **Report the gap.** The tool prints how many artifacts WPShield would *not* refuse, and lists them.
  Removing that, or quietly folding non-executable artifacts into the covered count to make the
  number smaller, turns a measurement into an advertisement. `not-applicable` exists so that
  `not-covered` keeps meaning something, and is only for artifacts where a request is genuinely not
  how the harm happens.

## Distribution

The project's own documentation says WPShield is not approved for production traffic. Distribution
must not contradict that, because a download is read by more people than a warning is.

- Nothing publishes to NuGet. No `PackAsTool`, no `ToolCommandName`, no `PackageId`, no
  `IsPackable=true`. A `dotnet tool install -g` route installs a security gateway for people who
  never opened the README, and a published package identifier cannot be withdrawn afterwards.
- Releases are prereleases until M7 completes, and none is ever marked "latest". GitHub keeps a
  prerelease out of the releases badge, out of the sidebar link and out of `/releases/latest`, so
  the default path a stranger takes through this repository does not end at a runnable gateway.
  Removing `prerelease: true` before M7 is the single change that undoes that.
- If a release attaches a built artifact, the artifact file name, the release body and the assembly
  metadata must each say it is a research preview not approved for production traffic — the file
  name most of all, because a zip gets renamed, forwarded and unpacked months later by someone who
  never saw the release page. Builds are unsigned until M6, so a checksum ships beside the archive.
- No installer and no container image. A Linux container is not a deployment target for a gateway
  whose rules encode an IIS attack surface, and shipping one would imply otherwise.
- `site/index.html` must carry the research-preview warning above the fold — before any capability
  description and without scrolling. The landing page is read by evaluators who will never open the
  README, so it is the page where that warning has to be unmissable, not a callout further down.
- Assembly and package metadata must not describe WPShield as production-ready, and the assembly
  version must match the version declared in `Directory.Build.props`.
- **One copy of each library serves both programs, so each must find there the release it was built
  with** ([ADR 0003, amendment 1](docs/en/adr/0003-operator-tooling-in-dotnet.md)). `wpshield publish`
  compares each program's `deps.json` with the directory and refuses another assembly version, lower
  or higher, or an older patch. Answer a refusal by moving the dependency for both programs or by
  holding it back, never by relaxing the check or by comparing names again: ModelContextProtocol 2.5.0
  passed every test and `wpshield mcp` could not start from the package.

## Documentation and figures

- Figures ship as light/dark pairs: `docs/assets/<name>-light.svg` and `docs/assets/<name>-dark.svg`,
  referenced through `<picture>` with `prefers-color-scheme`. Never update one variant without the
  other. A single-variant edit is invisible in review and leaves half the readers looking at a figure
  that contradicts the text.
- **Desktop screenshots** use synthetic evidence and the desktop's native light palette. Regenerate
  the English and Spanish captures in `docs/assets/screenshots/` with the
  [screenshot command](docs/en/operator-reference.md#regenerate-desktop-screenshots).
  The repository's social preview and the landing page's `og:image` are `assets/social-preview.png`, rendered
  at 1280 x 640 from `tools/social-preview/social-preview.html` with the English analyst capture; re-render it when that
  capture changes, and keep its research-preview badge.
- Alt text states the figure's argument in a full sentence, not its title. A figure whose argument
  only exists in the pixels is unavailable to a screen reader and to every renderer that is not
  GitHub.
- A figure must never depict real topology. Placeholder hostnames and loopback ports only, exactly
  as in configuration examples.
- Third-party names (Microsoft, Windows Server, IIS, Microsoft Defender, WordPress, Elementor,
  Google Site Kit) are used only to identify the software WPShield interoperates with. Affiliation
  and trademark statements live in `NOTICE.md`; do not restate or contradict them elsewhere.

## Validation commands

```powershell
dotnet restore WPShield.slnx
dotnet build WPShield.slnx --configuration Release --no-restore
dotnet test WPShield.slnx --configuration Release --no-build
dotnet format WPShield.slnx --verify-no-changes
git diff --check
```

## Commit convention

```text
feat(scope): description
fix(scope): description
test(scope): description
docs(language): description
security(scope): description
refactor(scope): description
```
