# Inbound mail on a Windows host: what WPShield covers and what it does not

**Technical assessment, December 2026** · revision `4810700` · [Español](../es/cobertura-correo-entrante.md) · [Priorities](security-priorities.md) · [AI analyst](ai-analyst-assessment.md)

Written from the repository and public sources, for a mail server that runs on the same Windows host as the web sites. **No
mailbox, message, mail configuration, log or live server was read**, and no effectiveness rate was measured. Anything proposed
here needs an architecture decision and tests before it reaches the [roadmap](../../ROADMAP.md).

## Decision

**Filter before delivery, and use WPShield to show what happened to each threat.** Catching a fraudulent invoice, a
deceptive link or a dangerous attachment needs a decision point that can read the message while it still controls delivery.
That is a mail filter's job. WPShield can bring the filter's verdicts together, warn when inspection failed and connect
campaigns, **without ever storing a message**.

**Keep the mail server itself on a maintained release.** A filter in front reduces exposure; it cannot patch the service
behind it. Test an upgrade on an isolated copy first, with a backup that restores data, configuration and messages together,
and a change window with an owner.

| Order | Decision | Outcome |
| --- | --- | --- |
| P0 · First week | Check what inspects each message today, which engines run and every delivery path | Know where visibility ends |
| P0 · First pilot | Try a filtering gateway on a separate instance in front of the mail server, keeping the current filters | Detection and reversible quarantine tested without diverting real mail |
| P1 · Next | Propose a read-only WPShield mail sensor, off by default | Threats delivered, incomplete inspections and sensor health, in the command center |
| P2 · After the pilot | Connect campaigns, account access and forwarding changes; extend the analyst with counts | Investigate from evidence, without giving messages or any authority to the AI |

Start with one lab mailbox, one test domain and three daily questions: which threats were stopped, which reached a mailbox,
and which messages passed without a complete inspection. Each figure needs its period, its source and its coverage.

## 1. What WPShield covers today

| Surface | Evidence today | What it supports |
| --- | --- | --- |
| Network and Windows | The [port catalogue](../../src/WPShield.Host/Listeners/PortHintCatalog.cs) and the listener inventory | It can suggest SMTP, IMAP, POP3 or submission from a port. Not the service, an authentication, a content or a delivery |
| Mail access | None. The [service comparison](host-protection-benchmark.md) lists IMAP, POP3 and SMTP tests for later | A rejected recipient is not a failed password |
| Attachments and links | The gateway reads HTTP paths and multipart uploads | WordPress rules cannot read mail MIME, nor protect someone who opens a document on another device |
| Firewall | Confirmed blocks are real; `WPShield web` covers inbound TCP 80 and 443 only | **Never put a sender's, a relay's or a link's address on the web list.** Blocking shared mail infrastructure stops legitimate mail |
| Investigation | The collector, coverage intervals and local events can take a new source | After-delivery detection shortens the response. Proving prevention needs an outcome from the mail layer |

## 2. Architecture

| Option | Benefit | Cost and limit | When |
| --- | --- | --- | --- |
| The mail server's own filters | The least change | Check what the installed release really runs, its exceptions, and what it does when an engine fails | First assessment, or a host with no room for another instance |
| A self-managed filtering gateway in front | Content, rules and quarantine kept apart from the mail server | Another system to patch, size, watch and recover | Preferred when a separate instance is possible and local control matters |
| A managed filtering service | Possibly isolated attachment analysis, reputation and click-time checks | A third party processes the mail: residency, retention, availability, exportable verdicts and cost | When delegated operation matters and outside processing is acceptable |
| A reader of delivered mailboxes | Sees what the filter missed | Needs access to content, comes too late to prevent delivery | Only for an authorized, scoped investigation |

```text
External mail -> isolated SMTP filter -> mail server -> mailbox -> protected client
                        |                    |
                 filter verdict       delivery outcome
                         \                  /
                      a minimal local projection
                                 |
                     WPShield in Monitor -> local summary
                                 |
                       optional AI, with aggregates only
```

Record rejection, deferral, queue acceptance, quarantine, delivery, release and unknown as different outcomes: acceptance at
one hop does not confirm a mailbox delivery, and a later release changes the final outcome.

**Every path in.** Check primary and secondary receipt, forwarding, aliases, lists, catch-all addresses, local mail,
authenticated submission, IIS applications and WordPress forms. A message injected locally or by an application can bypass a
gateway in front. Make sure the mail server refuses deliveries outside the intended path, and that no relay can send to third
parties without authorization.

## 3. What a filter should catch

These are proposed policies for a validated mail layer. During the pilot WPShield only observes.

| Threat | Signals the filter needs | Action after validation | What confuses it |
| --- | --- | --- | --- |
| Exact domain impersonation | Visible identity, SPF, DKIM and DMARC alignment from a trusted evaluator | Apply the verified policy; tell a transient failure from a final one | Forwarding, lists and misconfigured legitimate senders |
| Executive or supplier impersonation | A familiar display name, a lookalike domain, a changed `Reply-To` | A warning and a review when independent signals coincide | Brands, subsidiaries and legitimate billing platforms |
| A changed bank account or a fraudulent invoice | An unusual payment request, urgency, a changed contact, even with valid DMARC | Pause the payment and confirm through a known channel; two approvals for sensitive changes | A compromised genuine account sends technically valid mail with no link |
| A credential phishing link | Text versus destination, lookalike domains, redirects, reputation | Quarantine on a reliable verdict; otherwise warn and use a known entry point | Tracking links; a destination can change after delivery |
| A QR code or a linked document | Bounded extraction of links and QR codes from supported formats | Treat the target as a link. Never ask a user to scan it to check it | A phone may be outside every desktop control |
| An executable, a shortcut or an active document | Real type, normalized name, MIME, active structures, antivirus verdict | Hold what policy forbids and confirmed malware | An extension alone says little |
| An encrypted, nested or oversized archive | Encryption, depth, entries, expanded size, analysis time, engine status | Classify as not inspected; use a secure exchange or an isolated review | Legitimate encrypted archives need an exception process |
| A fake administrator or security notice | The validated origin and a matching real event | Check the dashboard independently; never act on the message alone | Real alerts can arrive late; absence in WPShield proves nothing |

- **Sender authentication.** SPF authorizes a source for an SMTP identity, DKIM verifies a domain's signature, and DMARC
  requires the visible domain to align with one that passed. A pass authenticates neither a person nor an intent. Accept
  results only from your own evaluator or a defined chain of trust. [RFC 8601](https://www.rfc-editor.org/rfc/rfc8601.html) ·
  [Forwarding and lists](https://www.rfc-editor.org/rfc/rfc7960.html)
- **Links.** WPShield never visits a link, fetches a remote image or follows a redirect. Analysis that needs to navigate
  belongs in a specialized environment isolated from internal networks.
- **Attachments.** Check the antivirus engine's signature age, availability and errors, and keep its scanning interface
  isolated. A skipped or failed scan must never read as clean.
- **Business email compromise.** An unexpected invoice with changed details needs a call to a known contact, even when every
  technical check passes, never to a number, QR code or link the message supplied.

## 4. A WPShield mail sensor, as proposed

**Content stays out.** The filter inspects mail and keeps its quarantine in its own restricted place. WPShield receives
structured outcomes only: no mailbox credential, no mail administration right, no read of the mail server's database or
folders. A failure of WPShield or of the AI must neither stop delivery nor disable a filter.

1. **First source.** In a lab, take one filter decision record and one delivery record: which fields each release writes, its
   clock, and the local identifier that connects them. If a product gives counts only, report counts and mark single
   outcomes unknown.
2. **Correlation.** Count per message and final recipient, with an opaque local reference derived from a trusted internal ID.
   A sender's `Message-ID` is not enough. Never join by time or subject.
3. **Storage.** The single writer and the [event store](../../src/WPShield.Evidence/EvidenceEvents.cs): `mail.verdict`,
   `mail.delivery` and `mail.health`, with a closed set of codes, no address, and every bound of [ADR 0007](adr/0007-local-evidence-store.md).
4. **Coverage of its own.** Reception, antivirus, link analysis, delivery and authentication each with their own state and last
   reading. A healthy web sensor never vouches for mail.
5. **Privacy and the analyst.** Never stored or sent: e-mail addresses, names, subjects, bodies, headers, links, images,
   attachment names or bytes, paths, passwords or tokens. The analyst gets counts and coverage only, and the disclosure says so.

> In the last 24 hours there were 100 mailbox deliveries. The filter completed every required check on 96. Three encrypted
> attachments and one antivirus error left four deliveries without a full review. Two more were quarantined, and the outcome
> of one queued message is unknown.

Inspection coverage is 96/100: the two held and the one pending are not in the denominator. It measures inspection, not
detection. Without an independent delivery total, say "coverage unknown".

**Next, failed mail sign-ins.** SMTP, IMAP and POP3 authentication failures, told apart by protocol and kept with their own
coverage, are the natural next source: they are the same kind of evidence as the Remote Desktop and SQL Server failures
WPShield already reads. Until an amendment to [ADR 0009](adr/0009-deciding-what-to-block.md) says otherwise, they would be
observations and never feed the decision engine.

## 5. Response

| Situation | First action |
| --- | --- |
| Suspicious mail delivered | Do not open attachments or follow links. Report the reference through a trusted channel; the owner reviews it in the mail console and finds other recipients |
| Credentials entered | From a trusted device, change them and review sessions, tokens, forwarding and rules. Investigate later access and sending |
| A file opened | Isolate the device with its security owner and preserve evidence. The mail server cannot say what happened on the reader's device |
| A payment already made | Call the bank through a known channel at once and start the internal fraud process |
| Antivirus unavailable | Find the period and the messages affected. Alert through an independent channel before the queue or the disk fills. Never turn an error into "clean" |

## 6. Pilot tests and conditions to go on

Test addresses, `.example` domains, harmless messages and simulated verdicts only. Never distribute malware or contact a real
recipient.

| Case | Input | Required outcome |
| --- | --- | --- |
| 01 | A legitimate invoice and a benign PDF | Delivered, checks complete, no serious alert |
| 02 | An imitated sender with an untrusted authentication result | Only the trusted boundary's verdict counts |
| 03 | A legitimate list or forward with altered authentication | Context explained, no block on one mismatch |
| 04 | A bank account change with valid authentication | Independent human review, even without a link |
| 05 | Mismatched link text and domain, with a legitimate tracking control | The reason recorded with no navigation and no URL stored |
| 06 | A harmless QR code in a PDF or an image | A result, or an explicit limitation |
| 07 | A nested attachment with a synthetic marker and a test verdict | The inner part traced, or inspection declared incomplete |
| 08 | An encrypted or oversized file | The reason given, never a clean verdict |
| 09 | An engine that does not answer, or stale signatures | An independent alert, a degraded state and a visible recovery |
| 10 | One recipient held and one delivered, then a release | Both told apart and the outcome updated without duplicates |
| 11 | A repeated record, a restart, a rotation or a missing mapping | No double count and no invented delivery |
| 12 | A local application's message and a secondary entry path | The real control or gap recorded per path |
| 13 | Private markers and text that tries to steer the AI | No marker in the database, logs, reports, MCP answers or the provider |
| 14 | WPShield down, then the collector recovering | Mail unaffected; the gap recorded and recovered without duplicates |

Observe at least 14 representative days before going further, and review every business false positive. Required: no lost
control message, no leaked marker and no engine error shown as clean. One failed test stops the expansion; a small quiet
sample does not prove complete protection.

**Rollback and boundaries.** WPShield never changes the mail server, IIS, DNS, certificates, the firewall, a Windows service
or a public port by itself. Removing the sensor leaves mail intact. A filtering gateway needs its own manual plan to restore
the previous path and reconcile queues and quarantine without losing a message.
