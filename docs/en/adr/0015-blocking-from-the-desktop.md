# ADR 0015 — Blocking from the desktop: the operator clicks, WPShield writes one rule

- **Status:** Accepted (2026-12-12). Requested by Pedro Hernández. Amendment 1 (2026-12-12): applying the web block list.
  Amendment 2 (2026-12-12): the number of rules never refuses a block. Amendment 3 (2026-12-12): one confirmation can turn
  on the refresh of the web list.
- **Deciders:** Pedro Hernández (maintainer)
- **Affects:**
  - the desktop's attack tables, which gain **Block in the firewall…** and **Remove my block…**;
  - AGENTS.md, whose rule that firewall changes stay manual gains this one exception.

  **Not affected:** the WPShield service, the CLI, the MCP server, the analyst, the decision engine (ADR 0009) and the
  enforcer (ADR 0006). None of them can change the firewall.

## Context

ADR 0014 gave the operator proposals, commands and a read-back, and left the firewall to him. Every block is still the
same routine: see the address in a table, copy it, open a console, paste a command. He asked for the last step to be a
right-click, with the block in the `WPShield` group like the ones he makes himself.

ADR 0014 rejected "WPShield writes the rules" for two reasons, and left the door open for "a confirmation outside the
model":

- an elevated tool that writes firewall rules is a lever an attacker wants;
- one wrong rule locks the operator out.

The first is weaker than it looked for this case. Writing a rule needs elevation, and a process that is already elevated
can write any rule without WPShield. What would be a new lever is a *remote* path to the writer: the service, the MCP
server or the model. This ADR keeps all three away from it. The second reason is real, and it shapes everything below.

## Decision

**An operator picks a target in the desktop, confirms it, and WPShield writes one block rule, reads it back, and removes
it if it is not exactly what was asked.** Nothing else in WPShield writes to the firewall, and nothing blocks without
that confirmation. *(Amendment 3 makes one exception: the web list, once the operator turns its refresh on.)*

### 1. What the operator can do

On the right-click menu of **Attacks**, **Web**, **Web block list**, **Networks** and a network's addresses:

- **Block … in the firewall…**: the row, or every selected row.
- **Block its network …**: the /24 or /64 of the address.
- **Remove my block of …**: the way back.

A source's detail has the same action as a button. Each one opens a confirmation that shows the targets, what will happen
to each, and how to undo it. The confirm button is never the default button, so **Enter** does not block anything. One
confirmation covers at most 50 targets.

Without administrator rights the items are visible and disabled, and say why.

### 2. The rule

The one `wpshield proposals` already prints (ADR 0014, section 4):

- one rule per target, named `WPShield block <target>`, in group `WPShield`;
- inbound, block, every protocol, port and profile;
- a description with the counts the table showed, the day and a review date. Never an account name, a path or a label.

**A rule is created or removed, never edited.** One shared rule for every address would look tidier, but it has to be
refilled, and a refill that goes wrong can leave a block rule with no address. That rule blocks everybody. One rule per
target has no such state, and undoing it is removing it.

**It blocks everything from there, the web sites included.** The confirmation says so. `WPShield web` (ADR 0014,
amendment 8) is still the rule for an address that should lose only the sites.

### 3. Never against the operator

The checks are the engine's and the proposals' (ADR 0009, section 4; ADR 0014, section 3), read live:

- **Refused:** the allow-list, private and special addresses, this host's own addresses, and any target that holds an
  open Remote Desktop session. Nothing wider than a /24 or a /64.
- **A fact nobody could read refuses.** When the sessions, the rules or the settings cannot be read, nothing is blocked.
- **They run twice:** when the confirmation opens, and again when it is confirmed, because a session can open in between.
- **Warned, not refused:** a target from which somebody logged on by Remote Desktop since Windows started. It may be the
  operator's own home or the attacker who got in, and only the operator knows. When that record cannot be read, the
  confirmation says it is unknown.
- **Said:** a firewall that is off in the active profile, where a rule blocks nothing.

**What it does not know:** who is connected to SQL Server or to a site. An operator who mistyped a SQL Server password
from his office appears in the table like anybody else. The allow-list is what protects that address.

### 4. Write, read back, revert

1. The rule is built as an object outside the policy. Its address is set and read back there. An empty, `*` or different
   address stops it before anything is in force.
2. The rule is added.
3. Every rule is read again. **Done** is said only when there is exactly one rule with that name and it is exactly the
   one asked for.
4. Anything else is removed, and the removal is read back too. What cannot be proved is reported as unknown, with the
   command to look at by hand. It is never called done.

Windows removes a rule by name, whatever its direction. So a name that is already taken is refused, and a name held by
two rules is left for the operator. A rule of his that holds other addresses too is never removed.

The block index reads at most 200 rules of the operator's (ADR 0014, amendment 3). A block past that could not be shown,
so it is refused, with the advice to block whole networks. *(Amendment 2 ends this: the block is made, and the index reads
5,000.)*

### 5. Who can reach the writer

- The code that writes is one internal class of the desktop, and one class calls it. Nothing references the desktop.
- A test scans every source file and fails if the firewall's rule object, or the writer, is named anywhere else. Another
  keeps the proposal code free of any way to run a command (ADR 0014, section 4).
- **The analyst and the MCP server still only read.** The analyst can say what to block and name the menu. It never
  writes the command, and the confirmation is outside the model.
- The decision engine stays in Monitor. A decision never becomes a rule.

### 6. Where it is recorded

In the rule itself: its name, its description and its group. Windows also writes every rule change to its own firewall
log. The collector reads the rule within 15 minutes, as it reads the ones the operator makes by hand. The desktop marks
the rows at once from the reading it made after writing, and keeps the newest of the two.

There is no new writer to the evidence store, no new table and no migration.

## Consequences

- A block takes a right-click and a confirmation, and is the same rule as before.
- AGENTS.md changes: firewall rules stay manual except for this action.
- The desktop, when elevated, can now change the server. Before, it could change only WPShield's settings.
- Tests run against a firewall in memory. One test writes to a real Windows Firewall, with a documentation address, and
  only where `WPSHIELD_FIREWALL_WRITE_TEST=1` marks the computer as disposable: the CI runner. No developer's computer
  and no server is written to by running the tests.

## Alternatives considered

- **One rule with every address.** Rejected for now: see section 2. It scales further (a rule holds thousands of
  addresses), so it is worth revisiting if 200 rules stop being enough.
- **Running `New-NetFirewallRule`.** Rejected. It puts a shell between the confirmation and the rule, and the result has
  to be read back anyway.
- **Letting the service write, with the desktop asking it.** Rejected. The service would need administrator rights, and
  a local channel to it would be the lever this ADR avoids.
- **Blocking when the analyst recommends it.** Rejected. The evidence contains text the attacker wrote.
- **Buttons to apply and switch `WPShield web`.** Deferred: that rule holds a list, so it needs its own answer to the empty
  rule. Amendment 1 gives it for applying. The switch is still copied.

## Amendment 1 - applying the web block list (2026-12-12, requested by Pedro Hernández)

Merging it accepts it. It answers the alternative this ADR deferred: a button that applies `WPShield web`, the one rule
that holds a list. Keeping that list fresh meant saving a script and running it every day or two, and a list nobody
applies blocks nobody.

**What the operator does.** **Attacks → Web block list → Apply now…** opens a confirmation, on the same terms as section 1.
It shows who enters the rule, **who leaves it and can reach the sites again**, and whether the rule stays on or off.

**The danger, measured.** Windows takes an empty address list, or a lone comma, without an error and keeps it as `*`:
everybody. On an enabled web rule that takes every site down. So:

- **The rule is replaced, never refilled.** Section 2 still holds: a rule is created or removed, never edited.
- **The order is what makes it safe:**
  1. The new rule is built outside the policy, from 1 to 1,000 single canonical addresses, and read back there. It must
     hold exactly those addresses, on TCP 80 and 443 only. If not, the earlier rule was never touched.
  2. The earlier rule is removed, and the removal is read back.
  3. The new rule is added and read back. **Done** is said only when there is one rule with that name and it is exactly
     the one asked for.
- **Every failure leaves the sites open, or the earlier rule back.** A new rule that is not as written is removed. The
  earlier one is put back if it was a list of single addresses, and never if it blocked everybody. What cannot be proved
  is reported as unknown, with the command that switches the rule off.

**Only what was shown.** The list, its refusals and the rule are read again on confirming. An address that stopped
qualifying is left out, and one listed since waits for the next time. If the rule gained addresses meanwhile, nothing is
written: they would lose their block unseen.

**Refused, with the reason:** nothing listed; a list, a firewall or settings that cannot be read; several rules with the
name, since Windows removes by name; a rule with that name that is not an inbound block; a rule that something
else created, removed or added to while the confirmation was open; no room under the 200 rules.

**Warned:** somebody logged on by Remote Desktop from an address about to be blocked; the firewall is off; the sensor has
gaps, so an address may be leaving only because nobody was looking.

**What it costs:**

- Between steps 2 and 3 the list blocks nobody, for as long as one reading of the firewall takes. If the desktop dies
  there, the rule is gone and the sites are open. Applying the list again creates it.
- The rule is written whole, so anything else the operator changed in it by hand is lost. The confirmation says so.

**Unchanged.** The switch is still copied, not pressed. The script stays, for a host without the desktop and for several
rules with the name. Section 5 holds: one file writes, one class calls it, and the analyst only names the button.

**How it is tested.** Against a firewall in memory, with every failure above. The CI runner does it on a real Windows
Firewall: it makes the rule with the script, switches it off, applies a list, switches it on, applies 1,000 addresses, and
runs the script again. No server has run it yet.

## Amendment 2 - the number of rules never refuses a block (2026-12-12, requested by Pedro Hernández)

The operator of a host under attack needs more than 200 rules, and at 200 the desktop refused the next attacker.
The 200 was never a limit of Windows. It was how many rules WPShield could store in one reading, to mark the tables. A bound
on what WPShield can show had become a bound on what the operator could block, and that is the wrong way round.

**The rule from now on: what WPShield can store never refuses a block.** The checks of section 4 ask the firewall itself,
over every rule it holds.

- **Block in the firewall… and Apply now… no longer count rules.** Every other refusal stays.
- **5,000 rules are marked**, with 20,000 entries. Past that the block is still made, verified and undone, and the
  confirmation says a table may not show it. The reading is `partial`, so nothing says "not blocked" about what it left
  out.
- **One ceiling stays, and it is not the operator's count.** WPShield reads at most 20,000 firewall rules, Windows' own
  included, inbound and outbound. Past that it cannot prove that a name is free or that a rule was removed, so the desktop
  changes nothing and says the firewall could not be read. Old rules are then removed by hand.
- **A list of the operator's own loses no address in silence.** The store kept the first 2,000 entries of one rule and
  called the reading complete. It keeps them all now, up to the bound, and past it says so.

**Measured** on disposable Windows Server 2022 and 2025, with one address per rule:

| Rules | One reading of the firewall | One more rule | One reading stored |
|---|---|---|---|
| 200 | 35 ms | 4 ms | 48 KB |
| 1,000 | 55 ms | 5 ms | 246 KB |
| 5,000 | 230 ms | 9 ms | 1.2 MB |

**What it costs the store.** A reading is taken every 15 minutes, so a week of full copies would be about 800 MB:

- **A reading that changed nothing is kept once.** When the next one is the same, the older one becomes a short mark that
  says "the same as the next". The history still says since when a rule was there.
- **The readings that did change are bounded together at 64 MB**, oldest first, inside the seven days. The newest is
  always kept. Losing an old one only shortens how long WPShield can say a rule has been there.
- There is no migration. An older build reads the mark as a reading with no rules, which shortens that same time and
  claims nothing.

**Still worth doing:** blocking the /24 or the /64 when several of its addresses attack. It is one rule instead of many,
and it stops the neighbours that have not attacked yet.

**Not measured:** the speed of a busy server with thousands of firewall rules. One rule with many addresses (section 2)
stays the way out if it ever matters.

**How it is tested.** In memory, past the bound. The CI runner blocks and unblocks an address on a real Windows Firewall
that holds 300 more rules of the operator's.

## Amendment 3 - one confirmation can turn on the refresh of the web list (2026-12-12, with ADR 0016)

[ADR 0016](0016-automatic-blocking.md), stage 1, decides it and says why. What changes here:

- **The confirmation of amendment 1 gains a choice:** also keep the list up to date by itself, every 15 minutes. It is off
  until the operator picks it, after seeing the sites the list is built from and what to check first.
- **It repeats amendment 1 and nothing else.** The same class writes, the same checks run and the same read-back proves it.
  It can only replace `WPShield web`. Blocking an address, a /24 or a /64 still takes a confirmation each time.
- **Alone, a warning becomes a refusal.** Amendment 1 shows a person what is odd. With nobody looking, nothing is written
  and the last list stays.
- **Section 5 holds, with one more caller.** The refresh is handed one function, the one that refreshes the web rule, and
  only the program itself starts it. The test that guards the writer checks both.

## Revisiting this decision

- When the operator has blocked from the desktop for a month: how many rules, how many removed, and how they look in Windows
  Firewall.
- When the enforcer of ADR 0006 passes its validation. Automatic blocking of logons is a different decision from this one.
