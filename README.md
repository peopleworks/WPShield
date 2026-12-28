# WPShield

> [!IMPORTANT]
> **Research preview. WPShield is not approved for production traffic.** Keep the gateway on loopback during M1 and M2 and leave public IIS bindings in place.

WPShield (Windows Power Shield) watches IIS and WordPress sites on Windows Server so you can see the requests that reach your sites, follow failed logons to the host and ask an assistant about the recorded evidence.

**[Project site: peopleworks.github.io/WPShield](https://peopleworks.github.io/WPShield/)** · [Español](docs/es/)

[Command center](#command-center) · [Attacks on the host](#attacks-on-the-host) · [Requests to the sites](#requests-to-the-sites) · [Ask about it and the AI analyst](#ask-about-it)

## Command center

The desktop opens on the **Command center**, with collector coverage, logon and IIS evidence,
health, posture and firewall exposure on one screen. The captures below use a synthetic evidence
store. [Desktop guide](docs/en/operator-reference.md#desktop-command-center) · [Regenerate the captures](docs/en/operator-reference.md#regenerate-desktop-screenshots)

![The command center highlights an IIS PHP observation, a critical IIS posture finding and an open SMB port while showing the collector and health readings beside them.](docs/assets/screenshots/command-center-en.png)

## Attacks on the host

The desktop’s **Attacks** view shows failed RDP, SMB and other network logons, and failed SQL Server logins, from the last 24 hours and updates live. The **7 d** and **30 d** views use the evidence store. Address labels help identify known sources in the desktop and in `wpshield attacks`. [Attacks guide](docs/en/network-sensor-design.md#attacks)

A **Firewall** column in Attacks, Web, Networks and Protection says which rows your own Windows Firewall rules already block, and **Pending only** sets them aside, so the Networks 80/20 shows what to block next. `wpshield host blocks` reads your rules back and lists the covered addresses that were seen again afterwards. [What you already blocked](docs/en/operator-reference.md#what-you-already-blocked)

**Right-click an attacker to block it.** After a confirmation, WPShield creates one block rule for that address or its /24 or /64, in your Windows Firewall group `WPShield`, and reads it back. It refuses your allow-list, this host and any address with an open Remote Desktop session, and **Remove my block…** undoes it. The service, the CLI and the analyst cannot change the firewall, and nothing blocks by itself unless you turn on the web list below. [Block from the desktop](docs/en/operator-reference.md#block-from-the-desktop)

![The Attacks view groups failed logons by source and network, with labels and would-block decisions beside the matching addresses, and mutes the rows your own firewall rules already block.](docs/assets/screenshots/attacks-en.png)

## Requests to the sites

The desktop’s **Web** tab shows which IIS logs were read, groups findings by address and highlights
`WEB-OBS-001`, a PHP response outside WordPress entry points. [Web tab guide](docs/en/operator-reference.md#desktop-web-tab)

**Attacks by site** shows which of your sites are attacked most, and when. A log nobody read is hatched, never a zero.
[Attacks by site](docs/en/operator-reference.md#attacks-by-site)

![One row per IIS site with its attack signals by kind and one shaded cell per hour: one site took most of them in one night, and a site whose log was not read is hatched instead of empty.](docs/assets/screenshots/web-sites-en.png)

**Failing routes** shows which pages answer with an error, and what the IIS code means.
[Failing routes](docs/en/operator-reference.md#failing-routes)

![The Web tab shows an unreadable IIS site above the timeline and highlights a recorded PHP observation in red.](docs/assets/screenshots/web-en.png)

The **Web block list** tab proposes the addresses that keep sending requests no visitor sends, such as `/.env` or a
script under `uploads`, for one firewall rule of yours, `WPShield web`. It blocks TCP 80 and 443 only. **Apply
now…** shows who enters and who leaves the rule, and changes it when you confirm. There you can also let the open desktop
keep the rule up to date by itself, every 15 minutes. It is off until you do, and with a doubt it changes nothing and the
command center says why. `wpshield proposals --web` prints the same list and a script.
[Web block list](docs/en/operator-reference.md#desktop-web-block-list)

In the lab, the gateway sits in front of IIS and runs in **Monitor** by default. It records findings for executable uploads, `web.config` and suspicious request paths. [Gateway reference](docs/en/gateway-reference.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/site-requests-dark.svg">
  <img src="docs/assets/site-requests-light.svg" alt="In Monitor mode, the gateway forwards the request to its assigned IIS site and records the upload rule that fired.">
</picture>

<details>
<summary>Protection, Settings and Audit references</summary>

![Protection shows the collector and its active would-block decisions while WPShield is in Monitor mode.](docs/assets/screenshots/protection-en.png)

![Settings shows the demo allow-list, its audit history and the controls that require a reason before saving.](docs/assets/screenshots/settings-en.png)

![Audit references shows the coverage of a synthetic audit and previews the JSON for the selected record.](docs/assets/screenshots/audit-references-en.png)

</details>

## Ask about it

Use the read-only `wpshield mcp` server with Claude Desktop or Claude Code to ask about failed logons, source history and gaps in recorded evidence. [MCP setup and what leaves the host](docs/en/mcp-server.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/ask-evidence-dark.svg">
  <img src="docs/assets/ask-evidence-light.svg" alt="An assistant asks about a synthetic address and receives its recorded history and coverage from the read-only evidence store.">
</picture>

Or ask from the desktop. The optional **AI analyst**, off by default, answers in a fixed shape: a short answer, a table of findings, manual checks and the coverage gaps. It flags any line that would loosen protection, knows which addresses your own firewall rules already block, and never acts. Anthropic is the recommended provider; OpenAI and a local Ollama model also work. [Analyst guide](docs/en/analyst.md)

![The AI analyst answers which address attacked the most with a short-answer card, a table of failed logons with addresses left and counts right, and two lines flagged in amber as possibly loosening protection.](docs/assets/screenshots/analyst-en.png)

## Hear about it away from the server

`wpshield notify` mails you a bare signal through your own mail server: a Remote Desktop logon after many failures, WPShield stopping, IIS sites nobody is reading, the web list's task needing you, and the day's counts. Kinds and counts only, never an address, an account or a site, and never a link. You create its scheduled task yourself. [Set it up and what leaves the host](docs/en/mail-signal.md) · [Configurarlo y qué sale del servidor](docs/es/aviso-por-correo.md)

## Quick start

[First week on a server](docs/en/first-week.md) · [Primera semana en un servidor](docs/es/primera-semana.md)

Use an elevated PowerShell prompt on the IIS host. This sequence observes the host without putting
the gateway in the traffic path.

1. Get the research-preview ZIP and matching `.sha256` file from [Releases](https://github.com/peopleworks/WPShield/releases) when available. If there is no CLI artifact, [build it on a machine with the SDK](docs/en/operator-reference.md#build-the-release-to-carry-to-the-server). Replace `preview.zip` with the archive's filename and compare the hash with the `.sha256` file before extracting. The desktop is a second ZIP, `wpshield-desktop-…`, with its own `.sha256`.

   ```powershell
   Get-FileHash -LiteralPath .\preview.zip -Algorithm SHA256
   ```

2. From the extracted CLI folder, run preflight and review its blockers. It does not repair or change IIS.

   ```powershell
   .\wpshield.exe preflight
   ```

3. Read the audit findings and remedies. If moving pools off a shared identity, change its password only after every dependent pool has been moved and verified.

   ```powershell
   .\wpshield.exe audit
   ```

4. Install and start the Windows service in [collector-only mode](docs/en/deployment.md#collect-without-a-traffic-route) for continuous logon, IIS and host evidence. Use elevated `wpshield evidence collect` with the service stopped to [validate the same collector](docs/en/deployment.md#validate-collection-in-the-foreground).

5. In an elevated prompt, review recorded evidence and coverage.

   ```powershell
   .\wpshield.exe attacks --range 24h
   .\wpshield.exe host
   .\wpshield.exe host blocks
   .\wpshield.exe web --range 24h
   ```

6. Use `wpshield web --site <id|name> --markdown` to prepare a report for one site's maintainer. Check coverage and review the report before sharing. For example, with the synthetic IIS site `shop.example`:

   ```powershell
   .\wpshield.exe web --site shop.example --markdown | Out-File -Encoding utf8 -FilePath .\shop-web.md
   ```

## Current limits

- Monitor is the default. Host-level blocking is unavailable on `main`. ADR 0006 is accepted; the enforcer is in [draft PR #86](https://github.com/peopleworks/WPShield/pull/86).
- Production traffic remains outside the approved scope. During M1 and M2, run the gateway on loopback only.

## Status

| Capability | Status on `main` |
| --- | --- |
| Host observation | Desktop Attacks and Networks Pareto, with CLI history ([ADR 0007](docs/en/adr/0007-local-evidence-store.md)). |
| IIS web evidence | Per-site W3C log coverage, findings and Markdown reports ([ADR 0011](docs/en/adr/0011-http-evidence-from-iis-logs.md)). |
| Host facts and command center | Recorded health, IIS posture and firewall exposure ([ADR 0013](docs/en/adr/0013-host-facts-and-the-command-center.md)). |
| Decisions in Monitor | Records `would-block` decisions; no enforcement ([ADR 0009](docs/en/adr/0009-deciding-what-to-block.md)). |
| MCP server | Read-only queries over the local evidence store ([ADR 0008](docs/en/adr/0008-read-only-mcp-server.md)). |
| Optional AI analyst | Off by default; reads evidence and offers advice, never acts ([ADR 0010](docs/en/adr/0010-an-optional-ai-analyst.md)). |
| Proposals and your blocks | `wpshield proposals` lists what to block yourself, with each command and its undo, and the desktop blocks one with a right-click, or applies the web block list, after a confirmation ([ADR 0015](docs/en/adr/0015-blocking-from-the-desktop.md)). It can keep that list up to date by itself ([ADR 0016](docs/en/adr/0016-automatic-blocking.md)). Your own block rules are read back, marked in every view and the analyst, and checked against what was seen after them ([ADR 0014](docs/en/adr/0014-analysis-and-proposals.md)). |
| Validation | Windows build and tests; portable projects also tested on Linux ([CI](.github/workflows/build.yml)). |

See the [roadmap](ROADMAP.md) for milestones, validation and production activation criteria.

## Documentation and project links

- [Documentation index in English and Spanish](docs/README.md) · [Documentación en español](docs/es/)
- [Project site](https://peopleworks.github.io/WPShield/) · [Changelog](CHANGELOG.md) · [Support](SUPPORT.md)
- [Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Security policy](SECURITY.md) · [Threat model](THREAT_MODEL.md)
- [MIT License](LICENSE) · [Third-party notices](NOTICE.md) · Created by [Pedro Hernández at PeopleWorks](https://github.com/peopleworks)

## Made by PeopleWorks

WPShield is free and open source under the [MIT License](LICENSE), and will remain so.
PeopleWorks Services builds and maintains WPShield and also makes [Security Factor 365](https://sf.peopleworksservices.com/), a separate application security platform.
