using System.ComponentModel;
using System.Reflection;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

namespace WPShield.Cli.Mcp;

/// <summary>
/// The MCP face of <see cref="EvidenceTools"/>: names, descriptions and annotations, and nothing else.
/// Every tool is annotated read-only, non-destructive, idempotent and closed-world, and every
/// description carries the untrusted-text rule, because a description is what the model reads.
/// </summary>
[McpServerToolType]
internal sealed class WPShieldMcpTools(EvidenceTools tools)
{
    private const string Safety = " Read-only: nothing here blocks, unblocks or changes a setting. " + EvidenceTools.UntrustedNote +
        " Every answer has a coverage section: a gap is a period nothing was recorded, not a quiet one.";

    private const string Range = "One of 1h, 6h, 24h, 7d, 30d, 90d (default 24h). Leave it out when giving from and to.";
    private const string From = "Start of an explicit range, ISO-8601 UTC such as 2026-11-24T08:00:00Z. Needs to; at most 90 days before it.";
    private const string To = "End of an explicit range, ISO-8601 UTC. Needs from; not in the future.";
    private const string Limit = "How many rows to return, 1 to 100 (default 20). The answer says when more exist.";
    private const string WebRange = "One of 1h, 6h, 24h, 7d, 30d (default 24h).";
    private const string Site = "Only this IIS site, by its ID: the number of its W3SVC log folder. web_summary lists the IDs the sensor knows.";

    [McpServerTool(Name = "attacks_summary", Title = "Failed logons: summary", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Totals of failed logons recorded on this server - Windows logons (Remote Desktop, SMB and other network logons) and SQL Server logins from the network: attempts, source addresses, attempts on nonexistent accounts, and from when the range was fully recorded. Each source has its own coverage." + Safety)]
    public CallToolResult AttacksSummary(
        [Description(Range)] string? range = null,
        [Description(From)] string? from = null,
        [Description(To)] string? to = null) =>
        Result("attacks_summary", () => tools.AttacksSummary(range, from, to));

    [McpServerTool(Name = "top_sources", Title = "Failed logons: top source addresses", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The source addresses with the most failed logons in a range, with first and last attempt, attempts on nonexistent accounts, distinct accounts tried, their /24 or /64 network and how many other sources share it, the operator's label if one matches, and whether the operator's own firewall rules already block it." + Safety)]
    public CallToolResult TopSources(
        [Description(Range)] string? range = null,
        [Description(Limit)] int limit = EvidenceTools.DefaultLimit,
        [Description(From)] string? from = null,
        [Description(To)] string? to = null) =>
        Result("top_sources", () => tools.TopSources(range, limit, from, to));

    [McpServerTool(Name = "source_history", Title = "Failed logons: one address", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The history of one source address: when the store first saw it, on how many days, and a timeline of its failed logons. Account names and single attempts are included only if the operator enabled mcp.detailed_records; the answer says which. Says whether the operator's own firewall rules already block it." + Safety)]
    public CallToolResult SourceHistory(
        [Description("One IPv4 or IPv6 address, such as 203.0.113.7.")] string address,
        [Description("One of 1h, 6h, 24h, 7d, 30d, 90d (default 7d). Leave it out when giving from and to.")] string? range = null,
        [Description(From)] string? from = null,
        [Description(To)] string? to = null) =>
        Result("source_history", () => tools.SourceHistory(address, range, from, to));

    [McpServerTool(Name = "attack_timeline", Title = "Failed logons: timeline", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Failed logons per time bucket across a range, split into attempts on nonexistent accounts and the rest. Buckets the collector did not fully record are marked covered=false, never shown as a plain zero." + Safety)]
    public CallToolResult AttackTimeline(
        [Description(Range)] string? range = null,
        [Description("auto (default), 5m, 15m, 1h, 6h or 1d. At most 200 buckets.")] string? bucket = null,
        [Description(From)] string? from = null,
        [Description(To)] string? to = null) =>
        Result("attack_timeline", () => tools.AttackTimeline(range, bucket, from, to));

    [McpServerTool(Name = "coverage", Title = "What was recorded", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Which parts of a range the WPShield service actually recorded, per source, with the gaps and any problems it reported (log unavailable, service not running), and whether detailed rows still reach the start of the range. Ask this before concluding that a quiet period was quiet." + Safety)]
    public CallToolResult Coverage(
        [Description(Range)] string? range = null,
        [Description(From)] string? from = null,
        [Description(To)] string? to = null) =>
        Result("coverage", () => tools.Coverage(range, from, to));

    [McpServerTool(Name = "decisions", Title = "Block decisions: audit trail", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The audit trail of block decisions (would-block, protected, refused, report, expire; block, unblock and allow are reserved for Block mode, which does not exist yet) with rule, mode, reason and expiry, newest first. History only: a past decision is not necessarily in force now." + Safety)]
    public CallToolResult Decisions(
        [Description(Range)] string? range = null,
        [Description(Limit)] int limit = EvidenceTools.DefaultLimit,
        [Description("Only decisions about this address or network, such as 203.0.113.7 or 203.0.113.0/24.")] string? target = null,
        [Description(From)] string? from = null,
        [Description(To)] string? to = null) =>
        Result("decisions", () => tools.Decisions(range, limit, target, from, to));

    [McpServerTool(Name = "evidence_kinds", Title = "Other evidence: kinds", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The kinds of evidence other than failed logons stored in a range (for example HTTP requests the gateway refused, or FTP logons), with a count for each. Failed Windows logons and SQL Server logins have their own tools." + Safety)]
    public CallToolResult EvidenceKinds(
        [Description(Range)] string? range = null,
        [Description(From)] string? from = null,
        [Description(To)] string? to = null) =>
        Result("evidence_kinds", () => tools.EvidenceKinds(range, from, to));

    [McpServerTool(Name = "evidence_events", Title = "Other evidence: events of one kind", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Events of one kind in a range, newest first, optionally for one address. Single events (time, source, address, subject, detail) are returned only if the operator enabled mcp.detailed_records; otherwise only the count." + Safety)]
    public CallToolResult EvidenceEvents(
        [Description("The kind, as evidence_kinds lists it, such as http.request-refused.")] string kind,
        [Description(Range)] string? range = null,
        [Description(Limit)] int limit = EvidenceTools.DefaultLimit,
        [Description("Only events from this IPv4 or IPv6 address.")] string? address = null,
        [Description(From)] string? from = null,
        [Description(To)] string? to = null) =>
        Result("evidence_events", () => tools.EvidenceEventsOfKind(kind, range, limit, address, from, to));

    [McpServerTool(Name = "list_settings", Title = "Evidence store settings", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Every setting the evidence store knows, its value, whether it is the default, who changed it last and when it takes effect, including whether this server may return detailed records." + Safety)]
    public CallToolResult ListSettings() => Result("list_settings", tools.ListSettings);

    [McpServerTool(Name = "address_labels", Title = "Address labels", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The operator's names for known addresses and networks, such as an office or a monitoring service. A label describes; it never allows or blocks." + Safety)]
    public CallToolResult AddressLabels() => Result("address_labels", tools.AddressLabels);

    [McpServerTool(Name = "web_summary", Title = "Web requests: summary", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("What the IIS logs of this server's sites showed in a range (ADR 0011). First which sites' logs were read, which were not and why; then requests, client and server errors, their IIS codes (500.30) with what each means and the routes that fail most, findings of the request-path rules the gateway runs, and observations: WEB-OBS-001 a .php file that answered 2xx and is not a WordPress entry point (how a webshell answers), WEB-OBS-002 and -003 POSTs to wp-login.php and xmlrpc.php. Counts per rule and observation. Without site, also which sites were attacked most, how, by how many addresses, how many of those requests the site answered and when each peaked. The stray .php files that answered, by site. previous_period gives the same counts, with their own coverage and, without site, the attacked sites, for the window of the same length just before, to tell what changed. Evidence only: no decision is made from it, and only the operator's own web block list is built from it. Also the web block list (ADR 0014, amendment 8) in counts: addresses listed for the operator's own 'WPShield web' rule (TCP 80 and 443), how many it does not hold yet, and whether the rule is on. Site names only if the operator enabled mcp.detailed_records." + Safety)]
    public CallToolResult WebSummary(
        [Description(WebRange)] string? range = null,
        [Description(Site)] int? site = null) =>
        Result("web_summary", () => tools.WebSummary(range, site));

    [McpServerTool(Name = "web_top_sources", Title = "Web requests: top source addresses", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The addresses the IIS log evidence kept in a range, most flagged first: requests, client errors, rule findings, observations, POSTs to wp-login.php and xmlrpc.php, how many sites each reached, first and last request, their /24 or /64 network and how many other kept addresses share it, the operator's label, whether the operator's own firewall rules already block it, and where it stands on the web block list. An address is kept only when it was flagged or sent more than 50 client errors to one site in an hour." + Safety)]
    public CallToolResult WebTopSources(
        [Description(WebRange)] string? range = null,
        [Description(Site)] int? site = null,
        [Description(Limit)] int limit = EvidenceTools.DefaultLimit) =>
        Result("web_top_sources", () => tools.WebTopSources(range, site, limit));

    [McpServerTool(Name = "web_findings", Title = "Web requests: findings", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The newest web findings and WEB-OBS-001 observations in a range, optionally for one site or one address: time, site ID, address, method, status, the rule and observation IDs and the score. The normalized path, the user agent and the site name are returned only if the operator enabled mcp.detailed_records; the answer says which." + Safety)]
    public CallToolResult WebFindings(
        [Description(WebRange)] string? range = null,
        [Description(Site)] int? site = null,
        [Description("Only findings from this IPv4 or IPv6 address.")] string? address = null,
        [Description(Limit)] int limit = EvidenceTools.DefaultLimit) =>
        Result("web_findings", () => tools.WebFindings(range, site, address, limit));

    [McpServerTool(Name = "address_report", Title = "One address, every source", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("Everything the evidence store holds about one address in a range, in one answer: its failed logons, the decisions about it or its /24 or /64 and the one in force now, its web requests, findings and observations, the operator's label, whether the operator's own firewall rules already block it or its network, where it stands on the web block list, and whether the allow-list or a private range keeps the decision engine from deciding against it. Account names, site names and paths only if the operator enabled mcp.detailed_records." + Safety)]
    public CallToolResult AddressReport(
        [Description("One IPv4 or IPv6 address, such as 203.0.113.7.")] string address,
        [Description("One of 1h, 6h, 24h, 7d, 30d (default 7d).")] string? range = null) =>
        Result("address_report", () => tools.AddressReport(address, range));

    private const string HostSnapshot =
        " From the latest snapshot the WPShield collector took (ADR 0013), with its read time, its status and whether it is stale; no snapshot or an unreadable one means unknown, never none. This server never reads the host itself.";

    private const string HostNames =
        " Names of sites, pools, accounts, services and tasks, paths and addresses of this host are returned only if the operator enabled mcp.host_details; otherwise they read 'withheld'.";

    [McpServerTool(Name = "host_health", Title = "Host: health and restarts", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("How this server is doing: uptime and last boot, CPU, memory, free space per volume (the IIS log volume marked), the evidence store's size, the patch level as Windows reports it (build, kernel file version, last cumulative update and failed installs; facts, never a verdict of outdated), the unexpected restarts of the last 30 days with their bugcheck codes, and CPU and memory per hour over the last 24 hours." + HostSnapshot + HostNames + Safety)]
    public CallToolResult HostHealth() => Result("host_health", tools.HostHealth);

    [McpServerTool(Name = "iis_sites", Title = "Host: IIS sites", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The IIS sites of this server: ID, state, bindings (protocol, port, whether a binding answers every host name), the kind of identity each site's pool runs as and whether it is a local administrator, and whether the IIS log sensor reads the site's log. Counts by identity kind. No password is ever read." + HostSnapshot + HostNames + Safety)]
    public CallToolResult IisSites() => Result("iis_sites", tools.IisSites);

    [McpServerTool(Name = "iis_posture", Title = "Host: IIS posture", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The latest IIS posture summary of 'wpshield audit': its verdict (critical, warning, clear or unknown, with the reason), each finding's ID, severity and item count, pools running as an administrator out of all pools, PHP mapped at the server level, writable site folders, FTP overlaps, and the history of pools running as an administrator. AUDIT-008 to AUDIT-010 are the Windows settings outside IIS: passwords kept or sent in a weak form (WDigest, LM, NTLMv1), old protocols the server accepts (SMB 1, SSL 3.0, TLS 1.0, TLS 1.1) and LSA protection, as the registry sets them for the next start. AUDIT-011 counts the application pools that serve more than one web site. IDs and counts only, never names; the remedies are changes an operator makes by hand." + HostSnapshot + Safety)]
    public CallToolResult IisPosture() => Result("iis_posture", tools.IisPosture);

    [McpServerTool(Name = "listening_ports", Title = "Host: listening ports and exposure", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The TCP and UDP ports this server listens on, with the listening program's file name and an exposure verdict by the Windows Firewall rules (open-to-any, restricted, blocked, local-only, unknown); never 'reachable', because other network filters decide too. red marks SMB, RPC, SQL Server, MySQL, PostgreSQL, VNC and WinRM open to any address." + HostSnapshot + HostNames + Safety)]
    public CallToolResult ListeningPorts() => Result("listening_ports", tools.ListeningPorts);

    [McpServerTool(Name = "rdp_sessions", Title = "Host: Remote Desktop sessions and logons", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("The current sessions of this server and its Remote Desktop logons and reconnections in a range, with counts of users and source addresses, and which logons came from an address that failed to log on many times the day before (after_failures). Source addresses come from the LocalSessionManager log, never from what a client reports about itself." + HostSnapshot + HostNames + Safety)]
    public CallToolResult RdpSessions(
        [Description("24h or 7d (default 7d). The snapshot holds the last 7 days of logons.")] string? range = null) =>
        Result("rdp_sessions", () => tools.RdpSessions(range));

    [McpServerTool(Name = "host_inventory", Title = "Host: accounts, services or tasks", ReadOnly = true, Destructive = false, Idempotent = true, OpenWorld = false)]
    [Description("One inventory of this server. accounts: local accounts, whether enabled, administrator or Remote Desktop user, last logon and password age, and whether attackers try a local account's full name (a yes or no and a count; the names are never stored). services and tasks: those that are not Microsoft's, with the kind of account they run as, the executable's file name, whether it is signed, and flags for what their arguments contained (the arguments are never stored). Each with the changes of the last 7 days. all: the three at once in counts, with what changed and no list." + HostSnapshot + HostNames + Safety)]
    public CallToolResult HostInventory(
        [Description("accounts, services, tasks or all.")] string kind) =>
        Result("host_inventory", () => tools.HostInventory(kind));

    /// <summary>
    /// Every answer leaves as JSON text. An exception the tool logic did not expect becomes an explicit
    /// error naming only its type, so neither a stack trace nor an empty success reaches the model.
    /// </summary>
    internal static CallToolResult Result(string tool, Func<ToolAnswer> run)
    {
        ToolAnswer answer;
        try
        {
            answer = run();
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            answer = EvidenceTools.Failure(tool, "internal-error", $"The tool failed with {exception.GetType().Name}.");
        }
        return new CallToolResult
        {
            Content = [new TextContentBlock { Text = answer.ToJson() }],
            IsError = answer.IsError
        };
    }

    /// <summary>The tools, created from the attributed methods above, bound to one instance.</summary>
    internal static McpServerPrimitiveCollection<McpServerTool> Collection(EvidenceTools tools)
    {
        var target = new WPShieldMcpTools(tools);
        var collection = new McpServerPrimitiveCollection<McpServerTool>();
        foreach (var method in typeof(WPShieldMcpTools).GetMethods(BindingFlags.Public | BindingFlags.Instance))
            if (method.IsDefined(typeof(McpServerToolAttribute), inherit: false))
                collection.Add(McpServerTool.Create(method, target));
        return collection;
    }
}
