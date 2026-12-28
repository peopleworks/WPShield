# ADR 0017 — A bare signal by mail

- **Status:** Requested by Pedro Hernández (2026-12-16). **Accepted and built** (2026-12-16).
  - The maintainer chose the content (a bare signal), the four signals, and both mail ports.
  - This ADR proposes the rest, and merging the pull request that builds it accepts it: who sends, where the password
    lives, and the mail library.
- **Deciders:** Pedro Hernández (maintainer)
- **Affects:**
  - `wpshield notify`, a new CLI verb;
  - one scheduled task, which the operator creates by hand;
  - the folder `%ProgramData%\WPShield\notify`;
  - two dependencies, MailKit and `System.Security.Cryptography.ProtectedData`;
  - AGENTS.md, the threat model, and the "Not built" paragraph of ADR 0010, amendment 12.

## Context

Everything WPShield knows stays on the server: the desktop, the CLI and the analyst all answer there. The operator is not
always there. A Remote Desktop logon after many failed attempts, or a collector that stopped, waits until somebody opens
the desktop.

ADR 0010 left one thing out on purpose. Sending the analyst's review by mail "would put a description of the server's weak
points in a place WPShield does not protect". That is still true. A mail leaves for a mailbox, a provider, and the lock
screen of a phone, and anybody who reads any of them learns what is in it. An attacker who learns what WPShield saw also
learns what it missed.

So the content decides everything else. The maintainer chose a **bare signal**: what kind of thing happened and how many
times, and nothing that says who, from where, or what is weak. The details stay on the server.

Two rules frame the channel:

- **No order enters the server from outside.** The mail goes out only; WPShield never reads a reply.
- **Only minimal data leaves, and it is declared.** The table below declares it.

## Decision

### What a mail says

| Signal | Sent when | The mail says |
| --- | --- | --- |
| Remote Desktop logon after failures | A logon newer than the last one mailed, from an address that failed 5 or more times in the 24 hours before ([ADR 0013, amendment 3](0013-host-facts-and-the-command-center.md)) | How many, and the time of the latest, in UTC |
| Recording stopped | The logon collector has recorded nothing for 30 minutes | The time of the last record |
| Recording again | It records again after a mail said it stopped | That it does |
| Evidence store unreadable | The store cannot be opened | A fixed code: `missing`, `not-elevated`, `access-denied`, `schema` or `unreadable` |
| Sites not read (amendment 1) | More IIS sites than at the last run have a log WPShield cannot read; once more when none is left; and once when nobody can tell any longer | How many, and nothing else |
| The web list's task needs a person | The task `WPShield web refresh` ([ADR 0016, amendment 1](0016-automatic-blocking.md)) is disabled, its last result is not 0 or 1, it has not run for an hour, it does something else, others can change its program, or it is gone after it was seen | Which of these |
| The day's counts | Once a day, after a local hour the operator picks (07:00 by default) | Failed logons, the addresses they came from, web attack requests, Remote Desktop logons after failures, and whether WPShield is recording |

A count is written in one of three ways, and never as zero when nobody counted:

- a plain number;
- a number marked "at least", when the store covers only part of the day;
- "not recorded" or "could not be checked".

A mail never carries:

- an address, a network, an account or a user name;
- the computer's name, a site's name, a path or a user agent;
- a rule ID, a weakness, a setting, or anything else the store holds;
- a link.

The subject is fixed. The only free text is a label of up to 40 ASCII characters that the operator writes, to tell several
servers apart.

The headers name nothing about the computer either:

- The client greets the server with `[127.0.0.1]` and not with the computer's own address.
- `Message-Id` takes the sender's domain.
- `Date` is in UTC.

The mail server still sees the address the connection comes from, as it does for any mail.

### Who sends it

`wpshield notify run`, once per run, started by a scheduled task named `WPShield notify`:

- it runs as SYSTEM, every 15 minutes;
- Task Scheduler stops a run after 10 minutes, never starts a second one beside it, and starts a missed run as soon as it
  can.

The operator creates the task by hand from the line `wpshield notify task` prints. That line is printed only when nobody
but administrators can change the program's folder, which is the check of ADR 0016, amendment 1. WPShield never creates,
changes or removes the task. A run started any other way is refused unless it is elevated.

Three other senders were considered and rejected:

- **Not the service.** It runs as `NT SERVICE\WPShield` and is the process an attacker reaches first. A mail password in it
  would be one bug away. Mail is also no reason to give the service an outbound connection.
- **Not the operator's account.** Windows keeps a saved credential per user. A task that runs as the operator would make
  Task Scheduler store the operator's Windows password.
- **Not the desktop.** It is open only sometimes.

### Where the password lives

The settings and the password are kept in `%ProgramData%\WPShield\notify\mail.bin`:

- encrypted with DPAPI for this machine, with a fixed entropy;
- in a folder whose permissions are replaced: SYSTEM and Administrators, by SID, owned by Administrators, with
  inheritance off.

**DPAPI for the machine is not a secret from this computer.** Any process that can read the file can decrypt it, so the
folder's permissions are the protection. That is why:

- Every run first checks that nobody but administrators can read or change the folder, and that nothing above it can move
  it aside. If that fails, the run reads nothing and ends with code 5.
- Setup never takes over a folder that is a link, or one somebody else made first. Any local account can create folders
  under `ProgramData`. Taking over a junction would replace the permissions of whatever folder it points to.
- The password is asked for without showing it, or read from the first line of input. It is never a command-line
  argument.
- It is **never a setting and never in the evidence store**. Settings reach the analyst through `list_settings`, and
  `settings_history` keeps every value.

Use a mailbox that can only send: anybody who becomes an administrator of the server can read the password.

### How it is sent

The mail is sent with [MailKit](https://github.com/jstedfast/MailKit), which is MIT licensed:

- Port 465 speaks TLS from the first byte.
- Any other port must offer STARTTLS. A server that does not is refused before the password is sent.
- The certificate is checked the way Windows checks it, revocation included, and never skipped. These are MailKit's own
  defaults, written out so that a later edit cannot drop them by omission.
- What fails is reported as a code (`no-tls`, `certificate`, `auth`, `refused`, `timeout`, `connect`), never in the
  server's own words.

`MailSender.cs` is the only file that names the mail client, `MailVault.cs` is the only one that names DPAPI, and a test
says so.

### Bounds

An attacker can cause every event here, so:

- A run sends at most one mail.
- At most 4 mails an hour and 24 a day. A signal the limit holds back is raised again by the next run and sent once the
  limit allows: it is late, never lost.
- A mail the server does not take is not marked as said, so the next run tries again. A logon is bounded by the last one
  mailed, not by the day, so a mail server that refuses for longer than a day does not make it vanish.

### Exit codes of `notify run`

Task Scheduler shows the code as the task's last result.

| Code | Meaning |
| --- | --- |
| 0 | Sent, nothing new, or held back by the limit until a later run |
| 1 | Not set up |
| 2 | The mail server did not take the mail; the next run tries again |
| 3 | Something unplanned stopped the run |
| 4 | The settings could not be read |
| 5 | Somebody but administrators can change the program, or read or change the settings' folder |
| 6 | Not elevated |

### What a mail cannot say

The mail is sent by the server. A server that is off, cut off or broken sends nothing, and that silence looks like a quiet
day. The day's counts are what make silence noticeable: **a day without them is a day to look.** Noticing silence for the
operator needs something outside the server, and that is not part of this decision.

### The analyst

The analyst knows the signal exists and that it cannot see whether the signal is set up, ran, or sent anything:

- It never says the operator was or will be told by mail.
- When asked how to hear about events away from the server, it names `wpshield notify`.
- When asked whether the mail works, it names Task Scheduler's last result for `WPShield notify`.
- It never suggests putting addresses, names or findings in a mail.

No MCP tool or answer changes.

## Amendment 1 — Sites nobody is reading (2026-12-19)

**Requested by** Pedro Hernández ([issue 238](https://github.com/peopleworks/WPShield/issues/238)). Merging the pull
request that builds it accepts it.

A site added to IIS after WPShield was installed has a log folder without the service's read grant. WPShield recorded that
gap and showed the remedy only to somebody who opened the Web page and looked at that site. Until then, an attack on that
site is in no count.

**One answer for every reader.** `WebSiteWatch` decides what each site's state means. The desktop, `wpshield web`, this
mail and the analyst all ask it:

| State | Meaning | Asks for attention |
| --- | --- | --- |
| Not read | The folder refuses the service, logging is off, the format is not W3C, or the log of a site that was read before is gone | Yes |
| Not read on purpose | The same, and the operator named the site in `http.unwatched_sites` | No; it stays listed |
| No requests yet | IIS has written no log, because the site answered no request | No |
| No HTTP binding, or removed from IIS | There is no log to read | No; not counted |
| Unknown | The IIS configuration cannot be read, IIS logs every site to one file, or the sensor is not recording | Said as unknown, never as zero |

- **A stopped site whose folder refuses the service asks for attention too.** The service cannot see reliably whether a
  site runs, and that site would be unread from its first request. Name it in the setting if that is fine.
- **The mail carries the count only.** The reason, the folder and the name stay on the server. What a run remembers is the
  count too, so one site granted while another breaks between two runs changes nothing and is not mailed.
- **"No requests yet" is an inference.** WPShield sees no log where IIS is set to write one. A site that logs somewhere
  else, for example only to Event Tracing for Windows, looks the same and does not ask for attention.
- **Unknown is mailed once,** and only where the count was known before: a computer without IIS reads the same as one whose
  configuration is closed.
- **The day's web count reads "at least" while a site is unread.** The sensor runs on while a folder refuses it, and the
  first version called that count whole.

**WPShield still grants nothing.** The desktop and `wpshield web` give the lines to run by hand. They carry site IDs only:
the folders come from the IIS configuration when the operator runs them, so a name or a path can never become part of a
command.

## Amendment 2 — Whether the mail is leaving (2026-12-24)

Merging the pull request that builds it accepts it.

A changed mailbox password, a task nobody created and a disabled task end the mail, and the mailbox shows the same nothing for
the three. The run wrote its last error down, and only `wpshield notify status` showed it.

**The command center says it.** The **WPShield** tile has a line, **Mail signal**, and what needs a person is also said above
the tiles:

| Line | Meaning | Needs a person |
| --- | --- | --- |
| Working | A run in the last 45 minutes sent its mail, or had nothing to say | No |
| Not sent | The last run had something to say and the mail server did not take it; the reason is in words | Yes |
| Stopped | No run written down in 45 minutes, which is three runs of the task, or not only administrators can open the settings' folder | Yes |
| Never sent | The settings are saved and no run ever happened | Yes |
| Not set up | Nobody asked for the mail | No |
| Unknown | It could not be read | No |

- **It reads the runs' memory and nothing else.** The password is never decrypted to answer this. The folder's permissions are
  checked first, as every run does: whoever can write there could write that all is well.
- **It does not ask Task Scheduler.** A task that is missing, disabled or changed, or that is refused before it can write
  anything, has one thing in common: no run was written down lately.
- **After a restart it can read Stopped for up to 15 minutes,** until the task runs again.
- **The analyst still cannot see it,** and no MCP tool or answer changes. The mail's settings and its health stay out of the store.
- **It does not replace the day's counts.** A server that is off shows nobody its command center. A day without the counts is
  still a day to look.

## Alternatives considered

- **Mail the review or the findings.** This is what ADR 0010 left out. Rejected for the same reason: a mailbox is not
  protected by WPShield.
- **A chat bot.** A bot that reads messages is a channel through which an order could enter. Any such channel needs a
  decision of its own.
- **`System.Net.Mail.SmtpClient`.** Microsoft does not recommend it for new development and points to MailKit.
- **Send from the service.** Rejected above.

## How it is tested

Unit tests cover:

- **What a mail says:**
  - every signal and the change from stopped to recording again;
  - the web task's problems;
  - the daily mail, sent once a day;
  - with an address and an account name seeded in the store, the mail and the run's memory carry neither;
  - the text in English and in Spanish, with no link;
  - a count nobody could take is never written as zero.
- **The bounds:**
  - the hourly and daily limits;
  - a held-back signal is sent later and not dropped;
  - a refused mail is retried by the next run.
- **The headers:** the Date is in UTC, and no header names the computer or the user.
- **What is refused:**
  - every exit code;
  - settings that could carry a header;
  - setup over a junction, or in a folder somebody else owns.
- **The password:** it is encrypted for the machine, and a file this machine did not write is refused.
- **Two loopback mail servers:**
  - one that offers no TLS: the client stops there, and AUTH and the password are never sent;
  - one with a certificate nobody trusts: the client refuses before saying anything;
  - the greeting is `[127.0.0.1]`.

One CI step needs a disposable computer (`WPSHIELD_SCHEDULED_TASK_TEST=1`) and does this as Windows runs it:

1. An administrator runs setup.
2. The test reads the real permissions of the folder.
3. The line `task` prints creates the task.
4. The task runs as SYSTEM. It decrypts what the administrator saved, reaches a loopback server that offers no TLS, and
   ends with code 2 and `no-tls`.
5. After `remove`, the next run ends with 1.

**No test sends a mail.**

## Revisiting this decision

- When an operator asks for details in the mail, the answer stays no. The mail says where to look, and the server says
  what happened.
- If MailKit changes its licence or stops being maintained.
- If the signals turn out to be noise on real servers, the thresholds come from the evidence, not from a guess.
