using System.IO;
using WPShield.Cli.Host;

namespace WPShield.Cli.Notify;

/// <summary>Whether the mail of ADR 0017 is leaving, as its own runs left it written.</summary>
internal enum MailSignalState
{
    /// <summary>Nobody could look. Not the same as "not set up".</summary>
    Unknown,

    /// <summary>Nobody asked for the mail.</summary>
    NotSetUp,

    /// <summary>The settings are saved and no run ever happened: the task was most likely never created.</summary>
    NeverRan,

    /// <summary>
    /// The last run written down is older than <see cref="MailSignal.Late"/>: the task is gone, disabled or failing before it can
    /// say why.
    /// </summary>
    Stopped,

    /// <summary>Not only administrators can open the settings' folder, or nobody can tell, so every run refuses.</summary>
    FolderUnsafe,

    /// <summary>The last run had something to say and the mail server did not take it.</summary>
    NotSent,

    /// <summary>The last run is recent, and it sent its mail or had nothing to say.</summary>
    Working
}

/// <param name="LastRun">When the last run ended, or <see langword="null"/> when there was none or nobody could look.</param>
/// <param name="LastMail">The newest mail of the last day, or <see langword="null"/> when there was none.</param>
/// <param name="Error">Why the last mail was not sent, as one of the codes of <see cref="IMailSender"/>.</param>
internal sealed record MailSignalReading(MailSignalState State, DateTimeOffset? LastRun = null, DateTimeOffset? LastMail = null, string? Error = null);

/// <summary>
/// Reads whether the mail is leaving, for a person who is at the server (ADR 0017, amendment 2). A mail that stops looks like a
/// quiet day in the mailbox, so the server is where it has to be said.
/// </summary>
/// <remarks>
/// It reads the runs' memory and never the settings: the password is not decrypted to answer this. It does not ask Task
/// Scheduler either. A task that is missing, disabled, changed or refused before it could write anything has one thing in
/// common, that no run was written down lately, and that is what is looked at.
/// </remarks>
internal static class MailSignal
{
    /// <summary>Three runs of the task: one can be late, or fall on a restart.</summary>
    internal static readonly TimeSpan Late = NotifyCommand.Every * 3;

    internal static MailSignalReading ReadThisHost(DateTimeOffset now)
    {
        var folders = ProgramFolder.ForThisHost();
        return Read(new MailVault(MailVault.DefaultFolder), EvidenceAccess.IsElevated, folder => folders.Check(folder, secret: true).Safe, now);
    }

    /// <param name="closed">Whether only administrators can open a folder.</param>
    internal static MailSignalReading Read(MailVault vault, Func<bool> elevated, Func<string, bool> closed, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(vault);
        try
        {
            // Without elevation the folder looks as if it were not there.
            if (!elevated()) return new(MailSignalState.Unknown);
            if (!vault.Exists) return new(MailSignalState.NotSetUp);
            // Checked before reading, as every run does: whoever could write there could write that all is well.
            if (!closed(vault.Folder)) return new(MailSignalState.FolderUnsafe);
            var state = vault.LoadState();
            if (state.LastRun is not { } ran) return new(MailSignalState.NeverRan);
            DateTimeOffset? mail = state.Sent.Count == 0 ? null : state.Sent.Max();
            return now - ran > Late ? new(MailSignalState.Stopped, ran, mail, state.LastError)
                : state.LastCode == (int)NotifyExit.Done ? new(MailSignalState.Working, ran, mail)
                : new(MailSignalState.NotSent, ran, mail, state.LastError);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            return new(MailSignalState.Unknown);
        }
    }
}
