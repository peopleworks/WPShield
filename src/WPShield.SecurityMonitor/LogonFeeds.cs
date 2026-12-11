using WPShield.Evidence;

namespace WPShield.SecurityMonitor;

/// <summary>
/// Every failed-logon feed at once, for a reader that follows the logs itself - the desktop's live 24 hours. Windows
/// logons and SQL Server logins are read and followed together, so the live view counts what the store counts.
/// </summary>
public static class LogonFeeds
{
    /// <summary>The Windows channels and SQL Server's over the same window, each with its own coverage.</summary>
    public static AuthFailureSnapshot ReadRecent(DateTimeOffset end, TimeSpan window) =>
        Merge(AuthFailureFeed.ReadRecent(end, window), SqlLogonFeed.ReadRecent(end, window));

    internal static AuthFailureSnapshot Merge(AuthFailureSnapshot windows, AuthFailureSnapshot sql) =>
        new(windows.WindowStart, windows.WindowEnd, [.. windows.Failures.Concat(sql.Failures).OrderBy(f => f.Timestamp)],
            [.. windows.Coverage, .. sql.Coverage]);

    /// <summary>Follows both. Each reports its own errors under its own channel; stopping one never stops the other.</summary>
    public static IDisposable Watch(Action<AuthFailure> onFailure, Action<string, string> onError)
    {
        var windows = AuthFailureFeed.Watch(onFailure, onError);
        try
        {
            return new Both(windows, SqlLogonFeed.Watch(onFailure, onError));
        }
        catch
        {
            windows.Dispose();
            throw;
        }
    }

    private sealed class Both(IDisposable windows, IDisposable sql) : IDisposable
    {
        // SQL Server's feed first; the Windows feed is disposed even when that throws.
        public void Dispose()
        {
            using (windows)
            {
                sql.Dispose();
            }
        }
    }
}
