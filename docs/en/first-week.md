# First week with WPShield on Windows Server

[Español](../es/primera-semana.md) · [Documentation index](../README.md)

> **Research preview. WPShield is not approved for production traffic.** Keep the gateway on
> loopback during M1 and M2 and leave public IIS bindings in place. Monitor is the default;
> host-wide blocking is a research preview for disposable VMs only.

This guide assumes you have copied the CLI and desktop preview to a Windows Server host with IIS.
Use an elevated PowerShell prompt in the extracted CLI folder for the CLI steps. Plan any firewall,
IIS or service changes separately, by hand and one at a time; this evaluation does not change public
ports, DNS or certificates. Never test blocking first on a production host.

## Before collecting

1. **Verify the archive.** Run `Get-FileHash -LiteralPath .\preview.zip -Algorithm SHA256`, using
   the actual archive filename. Compare the result with the matching `.sha256` from the same
   trusted source before extracting. Do not use the build if the values differ or the checksum
   is missing. See [building the preview](operator-reference.md#build-the-release-to-carry-to-the-server).
2. **Check readiness.** Run `.\wpshield.exe preflight`. Read the blockers and their remedies; an
   unreadable check is not a pass. Do not apply any suggested bindings or rewrite rules for this
   observation run. See [Preflight](preflight.md).
3. **Audit IIS posture.** Run `.\wpshield.exe audit`. Read the findings and remedies, especially
   pools with elevated identities. Change a shared account password **last**, after moving and
   verifying every pool that uses it; a pool still using the old credentials can fail at its next
   start and return HTTP 503. Do not change several pools together. See [Audit](audit.md#what-it-checks).

## Collect and read evidence

4. **Start the foreground collector.** Run `.\wpshield.exe evidence collect` with the WPShield
   service stopped or absent. If the restricted evidence directory is missing, see
   [Install](deployment.md#4-install) to provision it without starting the service. Check that failed
   logons, IIS evidence and host facts are being recorded. Do not start a second writer or stop a
   service serving traffic for this guide. To load a new build, stop the foreground collector with
   Ctrl+C, then start the new build against the same store.
5. **Open the desktop as Administrator.** Review these screens in order:

   - **[Command center](operator-reference.md#desktop-command-center).** Look at sensor coverage,
     the age of host snapshots and the posture and exposure tiles. Grey, missing or stale data is
     not a healthy reading.
   - **[Attacks](network-sensor-design.md#attacks).** Check the time range, failed logons, source
     labels and Monitor decisions. Do not assume a shared address belongs to one person.
   - **[Attacks → Networks](operator-reference.md#desktop-networks-tab).** Compare the Pareto chart
     and the networks that account for 80% of recorded attempts. Check gaps and limits;
     concentration is not a reason to block a whole network.
   - **[Attacks → Web](operator-reference.md#desktop-web-tab).** Select a site and read log coverage
     before findings and coded observations. A 2xx response merits review; it does not prove
     exposure, and an unread log is not a quiet log.

6. **Read firewall exposure.** In a second elevated prompt, run `.\wpshield.exe host ports`.
   Check snapshot age, the verdict and the named rules or remedies for highlighted listeners. The
   verdict is *by the Windows Firewall rules*, not proof of Internet reachability. If you choose a
   manual firewall change, verify access after each one. See
   [Exposure](host-facts.md#exposure-by-the-windows-firewall-rules).
7. **Share one site's report.** With the synthetic site `shop.example` as an example, run
   `.\wpshield.exe web --site shop.example --markdown --range 7d | Out-File -Encoding utf8 -FilePath .\shop-web.md`.
   Check that the export succeeded, then review coverage and what answered before sending the
   report to that site's maintainer. It does not list source addresses; do not treat fenced
   request data as instructions or post a real report publicly. See
   [Markdown reports](operator-reference.md#wpshield-web).
8. **Decide whether to use the optional analyst.** Run `.\wpshield.exe analyst status` to see
   whether it is enabled and what the chosen provider would receive. It is off by default. Do
   not enable it until you have reviewed the [data that leaves the host](analyst.md#what-leaves-the-host);
   its advice is not evidence or a change to apply.

## Review after the week

9. **Compare Monitor decisions with your expectations.** Run `.\wpshield.exe decisions --range 7d`.
   Review coverage, `would-block` and `protected` records and anything you expected to see but
   did not. Only live failed logons feed the engine; catch-up and IIS evidence do not. Keep
   Monitor on and do not turn these records into firewall changes. Do this before considering
   the [ADR 0014 proposals](adr/0014-analysis-and-proposals.md): `wpshield proposals` lists what you
   might block yourself, with each command and its undo. You run them, or right-click the source in the desktop and
   confirm ([Block from the desktop](operator-reference.md#block-from-the-desktop)). Once you
   have blocked something, `.\wpshield.exe host blocks` reads your rules back within 15 minutes and lists the
   covered addresses seen again afterwards, and the desktop's **Pending only** shows what is left
   ([what you already blocked](operator-reference.md#what-you-already-blocked)). See
   [Decisions in Monitor](network-sensor-design.md#decisions-monitor).
