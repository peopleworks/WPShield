using System.Security;
using System.ServiceProcess;
using Microsoft.Win32;
using WPShield.Evidence;

namespace WPShield.Cli.Host;

/// <summary>
/// <c>sql_login_audit</c> (ADR 0013, amendment 2): the login auditing of every SQL Server instance installed here, from the
/// registry, and whether its service runs. Read-only: no key is opened for writing, no connection is made to SQL Server,
/// and only this one value of an instance is read.
/// </summary>
internal static class SqlAuditReader
{
    private const string Root = @"SOFTWARE\Microsoft\Microsoft SQL Server\";
    private const string DefaultInstance = "MSSQLSERVER";

    /// <summary>Both views: a 32-bit instance registers itself apart.</summary>
    private static readonly RegistryView[] Views = [RegistryView.Registry64, RegistryView.Registry32];

    public static HostFactReading Read(CancellationToken cancellationToken) =>
        Read(Instances, Level, Running, DateTimeOffset.UtcNow, cancellationToken);

    /// <param name="instances">The instances of one view, by name, with the key each one keeps its settings under. Empty when SQL Server is not there.</param>
    /// <param name="level">The raw login auditing value of one instance, or <see langword="null"/> when there is none.</param>
    /// <param name="running">Whether a service runs, or <see langword="null"/> when that cannot be read.</param>
    internal static HostFactReading Read(Func<RegistryView, IReadOnlyList<(string Name, string? Id)>> instances,
        Func<RegistryView, string, object?> level, Func<string, bool?> running, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var found = new List<SqlInstanceReading>();
        string? problem = null;
        foreach (var view in Views)
        {
            IReadOnlyList<(string Name, string? Id)> listed;
            try
            {
                listed = instances(view);
            }
            catch (Exception exception) when (Problem(exception) is { } reason)
            {
                problem = reason;
                continue;
            }
            foreach (var (name, id) in listed)
            {
                cancellationToken.ThrowIfCancellationRequested();
                // Two views of one installation name the same instance.
                if (found.Any(instance => instance.Name.Equals(name, StringComparison.OrdinalIgnoreCase))) continue;
                // One past the bound is enough to say there were more.
                if (found.Count > HostFacts.MaxSqlInstances) break;
                object? value = null;
                string? why = null;
                // The id is one key's name. Anything that would walk to another key is not one.
                if (string.IsNullOrWhiteSpace(id) || id.Contains('\\', StringComparison.Ordinal)) why = "instance-key-missing";
                else
                {
                    try
                    {
                        value = level(view, id);
                    }
                    catch (Exception exception) when (Problem(exception) is { } reason)
                    {
                        why = reason;
                    }
                }
                found.Add(new(name, value, running(ServiceName(name)), why));
            }
        }
        return SqlLoginAudit.Read(found, problem, now);
    }

    /// <summary>An instance's Windows service, which is also the provider its events carry.</summary>
    internal static string ServiceName(string instance) =>
        instance.Equals(DefaultInstance, StringComparison.OrdinalIgnoreCase) ? DefaultInstance : "MSSQL$" + instance;

    private static string? Problem(Exception exception) => exception switch
    {
        UnauthorizedAccessException or SecurityException => "access-denied",
        IOException => "registry-unreadable",
        _ => null
    };

    private static IReadOnlyList<(string Name, string? Id)> Instances(RegistryView view)
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
        using var names = machine.OpenSubKey(Root + @"Instance Names\SQL");
        return names is null ? [] : [.. names.GetValueNames().Where(name => name.Length > 0).Select(name => (name, names.GetValue(name) as string))];
    }

    private static object? Level(RegistryView view, string id)
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
        using var settings = machine.OpenSubKey(Root + id + @"\MSSQLServer");
        return settings?.GetValue("AuditLevel");
    }

    private const int ServiceDoesNotExist = 1060;

    /// <summary>
    /// Whether a service runs. An instance whose service is gone, such as one an uninstall left behind in the registry, does
    /// not run: nobody can log in to it. A state that could not be read is not known.
    /// </summary>
    internal static bool? Running(string service)
    {
        try
        {
            using var controller = new ServiceController(service);
            return controller.Status != ServiceControllerStatus.Stopped;
        }
        catch (InvalidOperationException exception) when (exception.InnerException is System.ComponentModel.Win32Exception { NativeErrorCode: ServiceDoesNotExist })
        {
            return false;
        }
        catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }
}
