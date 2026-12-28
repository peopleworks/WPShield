# A bare signal by mail

`wpshield notify` sends you a mail when WPShield needs you, through your own mail server. A mail says **what kind of thing
happened and how many times**, in UTC, and nothing else. It never carries an address, an account, a site or any other
detail. Open WPShield on the server to see what happened. The decision and its reasons are in
[ADR 0017](adr/0017-a-bare-signal-by-mail.md).

> [!IMPORTANT]
> The mail is sent by the server. A server that is off or cut off sends nothing, and that silence looks like a quiet day.
> The day's counts arrive every day, so **a day without them is a day to look.**

## What you get

| Mail | When |
| --- | --- |
| A Remote Desktop logon after 5 or more failed attempts | A new one, counted and timed |
| WPShield stopped recording logons, or records again | 30 minutes without a record; and again when it records |
| The evidence store could not be read | When it cannot be opened |
| Some IIS sites are not being read | When there are more than at the last run, once when none is left, and once when nobody can tell any longer. Only the number: open the command center, or run `wpshield web`, to see which and why |
| The task `WPShield web refresh` needs you | Disabled, a last result other than 0 or 1, idle for an hour, changed, a program others can change, or gone after it was seen |
| The day's counts | Once a day after the hour you pick: failed logons, addresses, web attack requests, Remote Desktop logons after failures, and whether WPShield records |

A count reads "at least" when the store covers only part of the day or, for web requests, when a site went unread; and "not recorded" when nothing was recorded. It is
never written as zero when nobody counted.

The limit is at most 4 mails an hour and 24 a day. A signal the limit holds back is sent by a later run; it is never
dropped.

## Set it up

Everything below runs in a PowerShell opened as administrator, from the folder `wpshield install` made.

1. **Save the settings.** Use a mailbox that can only send, because any administrator of this server can read its
   password.

   ```powershell
   .\wpshield.exe notify setup --host mail.example --port 587 --user alerts@mail.example `
       --from alerts@mail.example --to you@mail.example --label "Server A"
   ```

   - The password is asked for without showing it. With `--password-stdin` it is read from the first line of input. It
     is never an argument.
   - `--port 465` speaks TLS from the start. Any other port must offer STARTTLS, and a server that does not is refused
     before the password is sent.
   - `--to` takes up to 5 addresses, separated by commas.
   - `--language es` writes the mails in Spanish.
   - `--daily-at 7` is the local hour after which the day's counts go out.

2. **Send a test mail.** If it does not arrive, look in the spam folder.

   ```powershell
   .\wpshield.exe notify test
   ```

3. **Print the line that creates the task**, then run that line yourself:

   ```powershell
   .\wpshield.exe notify task
   ```

   - The task is `WPShield notify`. It runs `wpshield.exe notify run` as SYSTEM every 15 minutes.
   - The line is printed only when nobody but administrators can change the program's folder.
   - WPShield never creates the task itself.

4. **Check it ran.** In Task Scheduler, the task's **Last Run Result** should be `0x0`. `wpshield notify status` shows the
   task, the settings without the password, and the last run.

**If it stops later, the server says so.** The **Mail signal** line of the desktop's command center reads **Working**, or says
in words why no mail is leaving: a refused password, a task that does not run. The mailbox cannot tell you that.

To stop, run `wpshield notify remove --yes`, then remove the task with the line it prints.

## Exit codes

Task Scheduler shows these as the task's last result.

| Code | Meaning | What to do |
| --- | --- | --- |
| 0 | Sent, nothing new, or held back by the limit | Nothing |
| 1 | Not set up | Run `notify setup` |
| 2 | The mail server did not take the mail | `notify status` says why. The next run tries again |
| 3 | Something unplanned stopped the run | Run `wpshield notify run` by hand in an elevated prompt and read what it prints |
| 4 | The settings could not be read | Run `notify setup` again |
| 5 | Somebody but administrators can change the program, or read the settings' folder | `notify task` or `notify status` names who and what |
| 6 | Not elevated | The task must run as SYSTEM, as the printed line makes it |

Why a mail was not sent, as `notify status` shows it:

| Reason | Meaning |
| --- | --- |
| `no-tls` | The server offers no TLS on that port. Use 587 with STARTTLS, or 465 with `--security tls` |
| `certificate` | The certificate was refused: expired, for another name, or its revocation could not be checked |
| `auth` | The server refused the account or the password |
| `refused` | The server refused the sender or a recipient |
| `timeout`, `connect` | No answer, or no connection: the name, the port, or a firewall |

## What leaves the host

| Leaves | Where to |
| --- | --- |
| The kinds and counts above, times in UTC, and your label | Your mail server, then each recipient's mailbox |
| The account name and the password | Your mail server, over TLS only, to sign in |
| The address this server connects from | Your mail server, as with any mail |

Nothing else leaves:

- **Not in the mail:** an address, an account, the computer's name, a site, a path, a rule or a finding, and no link.
- **Not in the headers:** the client greets the server with `[127.0.0.1]`, the message ID takes the sender's domain, and
  the date is in UTC.
- **Never read:** WPShield reads no replies and no messages. Nothing that arrives by mail is ever an order.

The settings and the password stay in `%ProgramData%\WPShield\notify`:

- encrypted for this machine;
- in a folder only SYSTEM and Administrators can open.

The password is never a setting, never in the evidence store, and never shown.
