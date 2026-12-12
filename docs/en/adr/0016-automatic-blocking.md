# ADR 0016 — Automatic blocking: the web list first, then logons

- **Status:** Proposed (2026-12-12). Requested by Pedro Hernández. Nothing here is built, and each stage is accepted
  separately.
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
| Can it cut Remote Desktop? | No | Yes, at once (measured below) |
| Writer | Exists, checked against real firewalls in CI | In draft [PR #86](https://github.com/peopleworks/WPShield/pull/86), validation unfinished |
| New permission | None | Network Configuration Operators |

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
- **It runs while the desktop is open as administrator.** For a server nobody is logged on to, the window shows the
  command that creates a scheduled task for it. The operator creates that task by hand.
- **Every check of the button runs each time,** and nobody is there to answer a warning. So a doubt means nothing is
  written and the last list stays: a fact that cannot be read, a rule somebody changed by hand, several rules with the
  name, or an empty list.
- **A brake.** More than 200 new addresses at once are not applied. The command center says so and waits for a person,
  because a sudden flood can also be a mistake of ours.
- **The switch stays the operator's.** A rule he turned off is refreshed and stays off.
- **Nothing is written when nothing changed.** Replacing the rule leaves the sites without the list for as long as one
  reading of the firewall takes.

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
| ADR 0014, amendment 8 | The list is only as fresh as the operator's last apply | 1 |
| ADR 0009, sections 4 and 6 | `defense.mode` accepts only `monitor` | 2: accepts `block` when the guard is installed and answers |
| ADR 0006 | Connecting the engine needs a separate ADR | 2: this one |
| AGENTS.md, installer | `wpshield install` may touch exactly one service | 2: exactly two, both named by constants |

**Unchanged:** Monitor is the default. Stored history never becomes a block of the engine, web evidence never reaches it,
and the service, the CLI, the MCP server and the analyst never write a firewall rule.

## Alternatives considered

- **Both stages at once.** Rejected. Stage 1 is mostly code that already runs. Waiting for stage 2 would leave the sites
  without it, with nothing gained.
- **Logons through Windows Firewall rules, refreshed like the web list.** Rejected. A wrong rule on every port survives
  the program, the restart and the operator's way back in.
- **The enforcer inside the WPShield service.** Simpler: one service and no pipe. Rejected while the group it needs can
  also open ports. Revisit if Windows can grant the WFP permission alone; changing WFP's own access list was not tried.
- **The service refreshes the web list.** Rejected for the same reason.
- **The web list in the guard too.** Better in one way, because those blocks would die with the process. Worth doing once
  stage 2 is trusted. Until then it would make the web list wait.
- **Blocking on one request, or on rules that score 30.** Rejected. One stale link would block a visitor.

## If it is accepted

- **Stage 1** is one pull request: the refresh, its setting, the brake, the command center's line, the task's command,
  the analyst's wording, tests with every refusal, and both languages of the documentation.
- **Stage 2** is several, in this order: the validation, PR #86, the guard and its installer, and the mode with its trial.

## Revisiting this decision

- After two weeks of stage 1: how many addresses entered, how many the operator removed, and whether the brake fired.
- When a request that a person can make matches a rule that scores 100. That rule is wrong, and stage 1 made it visible.
