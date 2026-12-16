# ADR 0016 — Automatic blocking: the web list first, then logons

- **Status:** Requested by Pedro Hernández (2026-12-12). Each stage is accepted separately.
  - Stage 1: **accepted and built** (2026-12-12). See [Stage 1 as built](#stage-1-as-built-2026-12-12).
  - Its scheduled task: **accepted and built** (2026-12-15). See
    [Amendment 1](#amendment-1-2026-12-15-the-scheduled-task).
  - Stage 2: proposed. Nothing of it is built.
- **Deciders:** Pedro Hernández (maintainer)
- **Affects, once a stage is accepted:**
  - Stage 1: the desktop, the `WPShield web` rule, one new setting, AGENTS.md and ADR 0015;
  - Stage 2: `defense.mode`, the enforcer of ADR 0006, the installer, AGENTS.md and ADR 0009.

## Context

WPShield detects, proposes and, since ADR 0015, blocks when the operator clicks. Attacks do not wait for a click. He
asked for automatic blocking: the **Block - not available** card in Protection, and the web attacks of the last 24 hours.

Both were left out on purpose, for one reason: a wrong automatic block acts before anybody sees it. So the question is
what each kind of wrong block costs.

| | Web, TCP 80 and 443 | Logons, every port |
| --- | --- | --- |
| Evidence | Requests no visitor makes, such as `/.env` or `/.git/config` | Failed passwords, which people also cause |
| A wrong block costs | One visitor loses the sites | The operator can lose the server |
| Can it cut Remote Desktop? | No | Yes. A block cuts an open connection at once (measured below, not yet on a real session) |
| Writer | Exists, checked against real firewalls in CI | In draft [PR #86](https://github.com/peopleworks/WPShield/pull/86), validation unfinished |
| New permission | None for the service | Network Configuration Operators (`S-1-5-32-556`) |

They are two decisions with different risks, so this ADR makes them two stages.

## What was measured

On 2026-12-12, on disposable GitHub-hosted runners with Windows Server 2022 and 2025. The code was the enforcer of
PR #86, unchanged. The client was a container on the same computer. Run 49029432195; permissions, runs 49021896525 and
49023353751.

| Question | Result on both |
| --- | --- |
| Does a block win over an ordinary firewall rule that allows? | Yes: 0 of 26 connections |
| What happens to a connection that is **already open**? | It stops at once: 0 of 11 and 0 of 12 messages answered. It resumes when the process dies |
| How soon does everything open when the process is killed? | A connection started 57 to 67 ms later worked; 0 filters left |
| What do 10,000 blocks cost? | 0.8 to 1.0 s to add, about 17 MB more, no measurable change in connection time |
| Does a connection to Remote Desktop without a logon stop Block? | No, as intended |
| Can `NT SERVICE\WPShield` do it? | Not as installed. In Event Log Readers and Network Configuration Operators, yes |
| What else can a member of Network Configuration Operators do? | **Add and remove Windows Firewall rules.** It could not write to System32 or to another service's registry key |

**This is not the acceptance of ADR 0006.** Three things need a virtual machine with a console, and are still unknown:

- a firewall rule with **Override block rules** and an authenticated client;
- a real Remote Desktop session, on the allow-list and off it;
- third-party endpoint protection on the same host.

## Proposed decision

### Stage 1 - the web list keeps itself up to date

**The desktop program applies the web block list every 15 minutes, with the code that the Apply now… button runs
today.** The criterion does not change (ADR 0014, amendment 8): an address enters after two distinct requests that a
rule scoring 100 matched, and leaves about seven days later. The rule stays `WPShield web`, TCP 80 and 443 only, so it
can never cut Remote Desktop, SQL Server or SMB.

- **Off by default.** The operator turns it on in the same confirmation that applies the list, and turns it off there.
  It is a setting, `proposals.web_auto`, so every change is audited.
- **It runs while the desktop is open as administrator,** or from a scheduled task, described next.
- **Every check of the button runs each time,** and nobody is there to answer a warning. So a doubt means nothing is
  written and the last list stays: a fact that cannot be read, a rule somebody changed by hand, several rules with the
  name, or an empty list.
- **A brake.** More than 200 new addresses at once are not applied. The command center says so and waits for a person,
  because a sudden flood can also be a mistake of ours.
- **The switch stays the operator's.** A rule he turned off is refreshed and stays off.
- **Nothing is written when nothing changed.** Replacing the rule leaves the sites without the list for as long as one
  reading of the firewall takes.

**The scheduled task.** On a server nobody is logged on to, this is the real mechanism. Without it, nothing refreshes
after a restart until somebody opens the desktop. So it deserves its own answer:

- **What runs:** the desktop program with one argument. It refreshes the list once, without a window, and exits. It stays
  the only program that can write a rule.
- **As whom:** SYSTEM, so no password is stored. It reads `proposals.web_auto` every time and does nothing when it is off.
- **Who creates it:** the operator, by hand, with the command the window shows. The window shows it only when nobody but
  administrators can write to the program's folder. Otherwise any local user could replace a program that SYSTEM runs.
- **What it is, plainly:** an elevated program that writes firewall rules with nobody watching, from a list built out of
  logs that attackers write. ADR 0015 rejected "the service writes" for being close to this. The differences are that it
  listens to nobody, that it runs once and ends, and that the only thing it takes from the evidence is a canonical
  address, for one rule on two ports. If that is not enough, stage 1 can be accepted without the task.

**What it gives up, plainly.** A firewall rule outlives the program that wrote it. If the refresh stops, the last list
keeps blocking until somebody applies it again or turns the rule off. ADR 0006 avoids that on purpose. It is acceptable
here because `WPShield web` already works that way, and because a wrong entry costs one address the web sites.

**What to check before turning it on:** a site behind a CDN or a proxy shows the proxy's address in its log. If that site
is not in `http.proxied_sites`, an attacker behind the proxy can get the proxy blocked, and its visitors with it. The
confirmation has to list the sites and say this.

### Stage 2 - logons, with blocks that die with the process

**The decisions of `HOST-AUTH-001`, `002` and `003` become blocks in the enforcer of ADR 0006, for as long as the
decision lasts.** Those blocks are never firewall rules. Stopping the process or restarting the server opens everything.

**A separate service enforces them, `WPShieldGuard`.** The enforcer needs a group whose members can also open ports and
delete the operator's blocks. WPShield parses text that attackers write and, with the gateway in the path, traffic from
the Internet. It must not hold that permission. The guard:

- has its own virtual account, opens no port and reads no log written by an attacker's request;
- accepts one kind of message, from WPShield's account only, over a local pipe: an address or network, a rule and a
  duration;
- checks every request itself against the allow-list, the host's own addresses, private ranges, the open Remote Desktop
  sessions and the limits, and refuses when it cannot read one of them.

So a compromised WPShield could add blocks that expire, within a limit. It could not open anything.

**Turning it on is a trial.** The confirmation shows the allow-list, the open sessions and what would have been blocked
in the last 24 hours. Block then runs for 15 minutes. If nobody presses **Keep**, the guard opens everything and returns
to Monitor. An operator who locked himself out gets back in by waiting.

**Before stage 2 can be accepted:**

1. The three unknowns above, measured on a virtual machine.
2. PR #86 merged. Today it conflicts with `main` in two files.
3. The `protected` and `refused` decisions of the real host read by reason. They show whether the check of Remote
   Desktop sessions works under the service's account. If it does not, no logon can be blocked safely.
4. The operator's own address in `defense.allow`.
5. Monitor's `would-block` targets reviewed for the operator's own systems. An application with an old SQL Server password
   looks like an attack, and it would lose every port.

### What neither stage does

- It does not stop the first requests of a new address. The IIS log arrives up to a minute late, and the list needs two
  requests and a refresh. Refusing a request as it arrives is the gateway's job.
- It does not stop an attack with one attempt per address, or a web shell driven by requests that look ordinary.
- It is not a decision of the analyst. The analyst reads what was blocked and explains it. It never causes a block.

## What would change in accepted texts

| Text | Today | Stage |
| --- | --- | --- |
| ADR 0015, decision and section 5; AGENTS.md | Nothing blocks without a confirmation each time | 1: one confirmation turns on the refresh of the web list, and only that |
| AGENTS.md, live reads | The desktop reads the rules and sessions only when a person asks | 1: also on each refresh |
| AGENTS.md: "History, never the source of a block" | Nothing turns stored records into a block by itself | 1: the web list does. It is built from the stored findings of the last 7 days |
| ADR 0014, amendment 8 | "Not a decision", and only as fresh as the operator's last apply | 1: the program applies it alone |
| ADR 0011, decision | Web evidence is enforced through ADR 0006, after an amendment to ADR 0009 | 1: through the `WPShield web` rule instead |
| ADR 0002 | WPShield writes no firewall rules by itself, and a tool that does needs a dead-man's switch that removes them | 1: one rule on two ports, without that switch, because it cannot lock the operator out |
| ROADMAP.md, opening statement | No milestone changes firewall rules automatically | 1: except that rule |
| ADR 0009, section 6 | `defense.mode` accepts only `monitor`, and changes at the next start | 2: accepts `block` when the guard is installed and answers. The trial has to end without a restart, so it changes at once |
| ADR 0006 | Connecting the engine needs a separate ADR | 2: this one |
| AGENTS.md, installer | `wpshield install` may touch exactly one service | 2: exactly two, both named by constants |

**Unchanged:** nothing blocks by itself until the operator turns it on. The decision engine still takes only live logons,
never stored history and never web evidence. The service, the CLI, the MCP server and the analyst never write a firewall
rule.

## Alternatives considered

- **Both stages at once.** Rejected. Stage 1 is mostly code that already runs. Waiting for stage 2 would leave the sites
  without it, with nothing gained.
- **Logons through Windows Firewall rules, refreshed like the web list.** Rejected. A wrong rule on every port survives
  the program, the restart and the operator's way back in.
- **The enforcer inside the WPShield service.** Simpler: one service and no pipe. Rejected while the group it needs can
  also open ports. Revisit if Windows can grant the WFP permission alone; changing WFP's own access list was not tried.
- **The service refreshes the web list.** Rejected for the same reason. The service runs all the time, and with the
  gateway in the path it answers the Internet. A task that runs once and ends does neither.
- **The web list in the guard too.** Better in one way, because those blocks would die with the process. Worth doing once
  stage 2 is trusted. Until then it would make the web list wait.
- **Blocking on one request, or on rules that score 30.** Rejected. One stale link would block a visitor.

## If it is accepted

- **Stage 1** is one pull request: the refresh, its setting, the brake, the command center's line, the task's command,
  the analyst's wording, tests with every refusal, and both languages of the documentation.
- **Stage 2** is several, in this order: the validation, PR #86, the guard and its installer, and the mode with its trial.

## Stage 1 as built (2026-12-12)

Pedro Hernández chose to build stage 1 first. Merging it accepts it.

**The scheduled task is not part of it.** It would run as SYSTEM with nobody watching, so it needs its own yes
([amendment 1](#amendment-1-2026-12-15-the-scheduled-task) gives it). Until
then the refresh runs only while the desktop is open as administrator. Disconnecting a Remote Desktop session leaves it
open. Signing out or restarting Windows closes it, and then the last list keeps blocking until somebody opens WPShield
again.

**What the proposal left open, and how it was decided:**

- **It never creates the rule.** If `WPShield web` is missing, the operator may have removed it on purpose. Only the
  confirmation creates it. The same happens if the desktop dies between removing the old rule and adding the new one: the
  sites are open, and the command center says there is no rule.
- **A change by hand is seen, not guessed.** The rule's description ends with a fingerprint of its addresses. The refresh
  replaces the rule only when the addresses still match it and the ports, the profiles and the conditions are the ones
  WPShield writes. A rule made by an earlier version has no fingerprint, so turning the refresh on writes it once. The
  switch is not part of it: turning the rule off is not a change by hand.
- **No site's log read in the last 15 minutes stops it.** Nobody can then say that an address stopped attacking. A gap some
  days ago does not stop it: the worst it does is reopen the sites to one address.
- **An empty list is not always good news.** When the open Remote Desktop sessions cannot be read, every address is refused and
  the list is empty. That is said as what it is, a check nobody could make, and not as "nothing is listed".
- **An address somebody logged on from by Remote Desktop waits for a person.** It may be the operator. The confirmation
  only warns about it; alone, the refresh leaves it out, applies the rest and says which one. The question it asks is
  smaller than the engine's: a logon within the days the list looks back, not since Windows started. So a log too short
  for the second usually answers the first. One that cannot answer it stops the refresh.
- **One writer at a time.** Two WPShield windows, of one session or of several, take turns. Otherwise both could remove the
  rule and both create one.
- **Only the confirmation turns it on,** after listing the sites and what to check. `wpshield settings set` and the
  Settings window refuse `true`, and accept `false` at any time. Turning it off is one click.
- **On is not the same as working.** The setting says what the operator chose. Only the open desktop knows whether it
  works, so only the command center says it, and it is green only after a recent refresh that read the rule back. The CLI
  and the analyst say **on** or **off**, and that they cannot see more.
- **It retries every 15 minutes** and keeps no memory between attempts. Closing the desktop waits up to 30 seconds for a
  write that has started.
- **A Windows Firewall that is off does not stop it,** and the command center says the rule blocks nothing.

**The switch that ADR 0002 asks for is not there.** That ADR wants every block rule removed when the program that keeps
them stops answering. Nothing does that for `WPShield web`. The rule covers two ports, so it cannot lock the operator out,
and it already outlives the desktop today, when a person applies it. If the refresh ever covers another port, this has to
be decided again.

**What it costs:** nobody is told outside the server. When the refresh needs a person, the command center says so, and it
waits until somebody looks.

**How it is tested.** Over a firewall in memory: every reason above writes nothing, 200 new addresses go in and 201 wait,
a rule that is off stays off, and nothing is written when nothing changed. A scan fails if the refresh can reach anything
but the web rule, or if anything but the program itself starts it. The CI runner does one refresh on a real Windows
Firewall, over a rule the script made, then changes it by hand and checks that the next one leaves it alone. No server has
run it yet.

## Amendment 1 (2026-12-15): the scheduled task

Pedro Hernández gave the scheduled task its own yes. It is built as the proposal describes it, with what follows.

**What runs.** `WPShield.Desktop.exe --refresh-web-list`. The program decides before WPF starts: no window, no dialog, one
refresh and an exit code. The refresh is the open desktop's own, with the same checks and the same turn-taking, so every
reason that stops the open desktop writes nothing here too. The task and an open desktop can both run. They take turns,
and the second finds nothing to change.

**Who creates it.** The operator, in PowerShell opened as administrator, with the line the confirmation shows once the
refresh is on. The line registers `WPShield web refresh`, which runs as SYSTEM every 15 minutes. Task Scheduler ends a run
after 10 minutes and never starts a second one beside it. WPShield never creates, changes or removes a task, and a scan
fails if any source can. When the confirmation opens, it reads the task back: whether it exists, whether it runs this
program as SYSTEM with that one argument, and its last result. It also shows the line that removes the task.

**Only over a program that only administrators can change.** The desktop checks this before it shows the line, and again
at the start of every run. It reads the permissions of every file and folder of the program, and of every folder above
it, by SID. These accounts may change it: SYSTEM, Administrators, TrustedInstaller and the direct members of
Administrators.

- **In the program's folder and in every folder above it,** anybody else with a right to write, create, delete or change
  permissions says no. Above the program this matters if the program is removed and the task is not: nobody but an
  administrator may then put another program where the task looks.
- **On the drive's root** every user may create a folder, so there only a right that moves a folder of the path aside
  counts, unless the program's folder is right under the root: then nothing would stop a user from creating it again, and
  the root says no.
- **These say no too:** an owner who is not one of those accounts, a link, an entry it cannot read, and more than 5,000
  items.

The check inside the run cannot stop a program somebody already replaced, because that program would not run this code.
What it stops is this program carrying on as if nothing had changed.

When a task exists over a folder that others can change, the confirmation says so first, in red, with the line that
removes it. The suggested place is `C:\Program Files\WPShield Desktop`. `wpshield install` does not install the desktop.

**What a run says.** Task Scheduler keeps the exit code as the task's last result, and the confirmation puts it into words.

| Code | Meaning |
|---|---|
| 0 | The rule holds the list, or nothing is listed. |
| 1 | The refresh is off. Nothing was written. |
| 2 | It changed nothing or left addresses out, for a reason the command center would show as needing you. |
| 3 | The write failed. The earlier rule is back, or the sites are open. |
| 4 | Whether it is on, or the list, could not be read. |
| 5 | Somebody who is not an administrator can change the program, or nobody could tell. Nothing was read or written. |
| 6 | It did not run as SYSTEM or as an administrator. |
| 7 | It did not end within 5 minutes. |

**A run has a time limit.** After five minutes it ends with code 7. A write that has not started by then does not start,
and the run waits up to 30 seconds for one that is under way. Task Scheduler ends it at 10 minutes in any case. A run cut between removing the old rule and adding the new one
leaves no rule, and the sites open. Nothing recreates the rule, so the next runs end with code 2 until somebody applies the
list.

**What nobody sees.** The command center shows only the open program's own checks. While the desktop is closed, the only
record of the task's runs is its last result in Task Scheduler. WPShield stores nothing about those runs. The CLI, the MCP
server and the analyst say on or off, and that they cannot see the task.

The host inventory lists the task like any other: a SYSTEM task that runs an unsigned program with an argument. Its name
proves nothing, so the daily review keeps showing it. The operator can tell it is this task from its program path.

**How it is tested.** These are tested in memory: the codes, the order of the checks, the time limit, the folder check in
every case above, the line, and the window's words. On the CI runner, in a step of its own, the task is made with the line
the window shows and runs the program as SYSTEM in session 0. With no store it ends with code 4. With a store at its default
path and the switch off it ends with code 1, and with the switch on and no rule with code 2, creating none. With a rule
WPShield made, an address the store lists and a log read now, it puts the list into the rule: SYSTEM reads the store, the
firewall, the Remote Desktop sessions and the logons, and writes the rule. The same program, copied where every user can
change it, ends with code 5. No test proves that SYSTEM and an administrator's desktop take turns, or that the trigger
keeps firing after a restart, and no server has run the task yet.

## Revisiting this decision

- After two weeks of stage 1: how many addresses entered, how many the operator removed, and whether the brake fired.
- When a request that a person can make matches a rule that scores 100. That rule is wrong, and stage 1 made it visible.
