using System.Globalization;
using Microsoft.Web.Administration;

namespace WPShield.Cli.Enable;

/// <summary>
/// The only place in WPShield that writes an IIS setting.
/// </summary>
/// <remarks>
/// <para>
/// <b>Every method takes the site name and touches nothing else.</b> That is the structural half of
/// what [ADR 0005] permits: a verb may change IIS only for a single site the operator named on the
/// command line. The old invariant banned IIS writes outright and the script harness enforced it by
/// banning the cmdlets; the equivalent here is that this is the one type that can, every entry point
/// is scoped to one site, and a test asserts that nothing else in the assembly reaches
/// <see cref="ServerManager"/> to write.
/// </para>
/// <para>
/// <b>Nothing server-wide is reachable from here.</b> There is no method that touches
/// <c>system.webServer/proxy</c>, and there will not be: <c>preserveHostHeader</c> has no per-site
/// override and changing it on behalf of an operator who asked about one site is exactly the mistake
/// the invariant exists to prevent.
/// </para>
/// </remarks>
internal sealed class IisSiteWriter : IIisSiteWriter
{
    public const string ServerVariable = "HTTP_X_FORWARDED_PROTO";
    public const string RuleName = "WPShield";

    /// <summary>What the loop guard reads: where the connection arrived, which Windows knows and no client can write.</summary>
    internal const string GuardInput = "{LOCAL_ADDR}:{SERVER_PORT}";

    /// <summary>
    /// Takes the scheme out of IIS's own address of the request. It matches anything, on purpose: a condition that could fail
    /// would let the request past the rule, and so past WPShield. With no scheme the header goes empty and the gateway drops it.
    /// </summary>
    internal const string SchemeInput = "{CACHE_URL}";
    internal const string SchemePattern = "^(https?)?";

    private const string AllowedVariablesSection = "system.webServer/rewrite/allowedServerVariables";

    /// <summary>The private address the gateway forwards to: the one place where the rule must not act.</summary>
    internal static string GuardPattern(int destinationPort) =>
        FormattableString.Invariant($@"^127\.0\.0\.1:{destinationPort}$");

    public void BackupWebConfig(string sitePhysicalPath, string backupPath)
    {
        var source = Path.Combine(sitePhysicalPath, "web.config");
        if (File.Exists(source))
        {
            File.Copy(source, backupPath, overwrite: true);
        }
    }

    public void AddLoopbackBinding(string siteName, int port)
    {
        using var manager = new ServerManager();
        var site = Find(manager, siteName);

        site.Bindings.Add(
            FormattableString.Invariant($"127.0.0.1:{port}:"),
            "http");

        manager.CommitChanges();
    }

    public void RemoveLoopbackBinding(string siteName, int port)
    {
        using var manager = new ServerManager();
        var site = Find(manager, siteName);

        var binding = site.Bindings.FirstOrDefault(candidate =>
            candidate.BindingInformation.StartsWith(
                FormattableString.Invariant($"127.0.0.1:{port}:"), StringComparison.Ordinal));

        if (binding is not null)
        {
            site.Bindings.Remove(binding);
            manager.CommitChanges();
        }
    }

    /// <summary>
    /// Allows the variable for this site, in the server's configuration under a location of its own.
    /// </summary>
    /// <remarks>
    /// Not in the site's web.config: URL Rewrite locks this section there, and IIS answers 500 to every request of a site
    /// whose web.config holds a locked section.
    /// </remarks>
    /// <returns>Whether it was added. False when it was already allowed, and then it is not ours to take away.</returns>
    public bool AllowServerVariable(string siteName)
    {
        using var manager = new ServerManager();
        _ = Find(manager, siteName);
        var collection = AllowedVariables(manager, siteName);

        if (collection.Any(IsOurVariable))
        {
            return false;
        }

        var element = collection.CreateElement("add");
        element["name"] = ServerVariable;
        collection.Add(element);

        manager.CommitChanges();
        return true;
    }

    public void DisallowServerVariable(string siteName)
    {
        using var manager = new ServerManager();
        var collection = AllowedVariables(manager, siteName);

        if (collection.FirstOrDefault(IsOurVariable) is { } element)
        {
            collection.Remove(element);
            manager.CommitChanges();
        }
    }

    private static ConfigurationElementCollection AllowedVariables(ServerManager manager, string siteName) =>
        manager.GetApplicationHostConfiguration().GetSection(AllowedVariablesSection, siteName).GetCollection();

    private static bool IsOurVariable(ConfigurationElement entry) =>
        string.Equals(entry["name"] as string, ServerVariable, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Adds the rule at position zero.
    /// </summary>
    /// <remarks>
    /// First, not appended. Below a catch-all the rule either never runs or runs against the
    /// already-rewritten URL, and both look like a working site — which is why an operator who
    /// appended it by hand would have no symptom to notice.
    /// </remarks>
    public void AddRuleFirst(string siteName, int gatewayPort, int destinationPort)
    {
        using (var manager = new ServerManager())
        {
            var rules = Rules(manager, siteName);

            if (rules.FirstOrDefault(IsOurRule) is { } existing)
            {
                rules.Remove(existing);
            }

            var element = rules.CreateElement("rule");
            element["name"] = RuleName;
            element["patternSyntax"] = "ECMAScript";
            element["stopProcessing"] = true;
            element["enabled"] = true;

            element.GetChildElement("match")["url"] = ".*";

            // The loop guard: act on everything except what arrived on the private address, which is what the gateway
            // sent. It reads the connection and never a header, because IIS evaluates this before the gateway sees the
            // request: a guard on a header is one every visitor can write, and it let them past WPShield.
            var conditions = element.GetChildElement("conditions").GetCollection();
            var guard = conditions.CreateElement("add");
            guard["input"] = GuardInput;
            guard["pattern"] = GuardPattern(destinationPort);
            guard["negate"] = true;
            conditions.Add(guard);

            // Last, because {C:1} is the last condition that matched.
            var scheme = conditions.CreateElement("add");
            scheme["input"] = SchemeInput;
            scheme["pattern"] = SchemePattern;
            conditions.Add(scheme);

            var variables = element.GetChildElement("serverVariables").GetCollection();
            var variable = variables.CreateElement("set");
            variable["name"] = ServerVariable;
            variable["value"] = "{C:1}";
            variables.Add(variable);

            var action = element.GetChildElement("action");
            action["type"] = "Rewrite";
            action["url"] = FormattableString.Invariant($"http://127.0.0.1:{gatewayPort}/{{R:0}}");

            rules.AddAt(0, element);
            manager.CommitChanges();
        }

        // Read back, because a rule that is not first fails silently: the site works and nothing is inspected.
        using var check = new ServerManager();
        var first = Rules(check, siteName).FirstOrDefault()?["name"] as string;
        if (!string.Equals(first, RuleName, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                $"IIS kept the rule '{first ?? "(none)"}' before the WPShield rule, so WPShield would not see every request.");
        }
    }

    private static ConfigurationElementCollection Rules(ServerManager manager, string siteName) =>
        manager.GetWebConfiguration(siteName).GetSection("system.webServer/rewrite/rules").GetCollection();

    private static bool IsOurRule(ConfigurationElement rule) =>
        string.Equals(rule["name"] as string, RuleName, StringComparison.OrdinalIgnoreCase);

    public void RemoveRule(string siteName)
    {
        using var manager = new ServerManager();
        var config = manager.GetWebConfiguration(siteName);
        var rules = config.GetSection("system.webServer/rewrite/rules").GetCollection();

        var element = rules.FirstOrDefault(rule =>
            string.Equals(rule["name"] as string, RuleName, StringComparison.OrdinalIgnoreCase));

        if (element is not null)
        {
            rules.Remove(element);
            manager.CommitChanges();
        }
    }

    /// <summary>
    /// Sets <c>enabled</c> on the rule rather than removing it.
    /// </summary>
    /// <remarks>
    /// Disabling is the rollback, and an operator reaches for it when something is already going
    /// wrong. Keeping the element means re-enabling is one command and the rule's position in the
    /// order — the thing that is easy to get wrong and silent when you do — is preserved.
    /// </remarks>
    public bool SetRuleEnabled(string siteName, bool enabled)
    {
        using var manager = new ServerManager();
        var config = manager.GetWebConfiguration(siteName);
        var rules = config.GetSection("system.webServer/rewrite/rules").GetCollection();

        var element = rules.FirstOrDefault(rule =>
            string.Equals(rule["name"] as string, RuleName, StringComparison.OrdinalIgnoreCase));

        if (element is null)
        {
            return false;
        }

        element["enabled"] = enabled;
        manager.CommitChanges();
        return true;
    }

    private static Site Find(ServerManager manager, string siteName)
    {
        return manager.Sites[siteName]
            ?? throw new CliArgumentException($"No IIS site named '{siteName}'. Run 'wpshield preflight' to list them.");
    }
}

/// <summary>The seam. Everything that writes IIS is behind this, and every method names one site.</summary>
internal interface IIisSiteWriter
{
    void BackupWebConfig(string sitePhysicalPath, string backupPath);
    void AddLoopbackBinding(string siteName, int port);
    void RemoveLoopbackBinding(string siteName, int port);
    bool AllowServerVariable(string siteName);
    void DisallowServerVariable(string siteName);
    void AddRuleFirst(string siteName, int gatewayPort, int destinationPort);
    void RemoveRule(string siteName);
    bool SetRuleEnabled(string siteName, bool enabled);
}
