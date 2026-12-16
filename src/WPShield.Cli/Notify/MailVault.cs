using System.Globalization;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace WPShield.Cli.Notify;

/// <summary>How the connection to the mail server is protected. There is no plain choice.</summary>
internal enum MailSecurity
{
    /// <summary>The connection starts plain and must switch to TLS before anything else is said (port 587).</summary>
    StartTls,

    /// <summary>TLS from the first byte (port 465).</summary>
    Tls
}

/// <summary>
/// Where and how the signal of ADR 0017 is sent. Kept with the password in <see cref="MailVault"/>, never as a setting of the
/// evidence store: settings reach the analyst through <c>list_settings</c> and stay in <c>settings_history</c>.
/// </summary>
/// <param name="Label">The operator's own words for this server, to tell servers apart; never read from the host.</param>
/// <param name="DailyHour">The local hour after which the day's counts are sent, once a day.</param>
internal sealed record MailSettings(string Host, int Port, MailSecurity Security, string User, string From, IReadOnlyList<string> To,
    string Label, bool Spanish, int DailyHour)
{
    internal const int MaxRecipients = 5;
    internal const int MaxLabel = 40;

    /// <summary>Refuses what the sender could not use as given, before anything is saved.</summary>
    /// <exception cref="CliArgumentException">With the reason, in words the operator can act on.</exception>
    internal MailSettings Checked()
    {
        if (Uri.CheckHostName(Host) is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6))
            throw new CliArgumentException("--host is not a host name or an address.");
        if (Port is < 1 or > 65535) throw new CliArgumentException("--port must be between 1 and 65535.");
        if (string.IsNullOrWhiteSpace(User) || User.Length > 256 || User.Any(char.IsControl))
            throw new CliArgumentException("--user is required: the account the mail server knows this sender by.");
        if (!Address(From)) throw new CliArgumentException("--from is not one mail address.");
        if (To.Count is 0 or > MaxRecipients || To.Any(to => !Address(to)))
            throw new CliArgumentException($"--to takes one to {MaxRecipients} mail addresses, separated by commas.");
        if (Label.Length > MaxLabel || Label.Any(c => c is < ' ' or > '~'))
            throw new CliArgumentException($"--label takes up to {MaxLabel} plain ASCII characters.");
        if (DailyHour is < 0 or > 23) throw new CliArgumentException("--daily-at takes an hour from 0 to 23.");
        return this;
    }

    /// <summary>One plain address, with nothing a header could carry beside it.</summary>
    private static bool Address(string value) =>
        value.Length is > 2 and <= 254 && value.All(c => c is > ' ' and <= '~' and not ('<' or '>' or ',' or ';' or '"' or '(' or ')')) &&
        value.IndexOf('@') is > 0 and var at && at == value.LastIndexOf('@') && at < value.Length - 1;
}

/// <summary>What the vault holds: the settings and the password, never one without the other.</summary>
internal sealed record MailVaultContent(MailSettings Settings, string Password);

/// <summary>
/// The mail server's password and settings (ADR 0017), encrypted with DPAPI for this machine, in a folder only SYSTEM and
/// Administrators can open. Machine DPAPI lets any process that can read the file decrypt it, so the folder's permissions
/// are the protection: <c>wpshield notify setup</c> replaces them, and every run checks them again before reading.
/// </summary>
/// <param name="harden">Replace the folder's permissions; only a test, in a folder of its own, leaves them.</param>
internal sealed class MailVault(string folder, bool harden = true)
{
    internal const string FileName = "mail.bin";
    internal const string StateName = "state.json";

    /// <summary>Bounds what is read back, so a file put there by somebody else cannot make a run read without end.</summary>
    internal const int MaxBytes = 64 * 1024;

    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("WPShield notify 1");

    internal static readonly JsonSerializerOptions Json = new()
    {
        Converters = { new JsonStringEnumConverter() },
        WriteIndented = true
    };

    internal static string DefaultFolder =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "WPShield", "notify");

    internal string Folder { get; } = folder;

    internal string FilePath => Path.Combine(Folder, FileName);

    internal string StatePath => Path.Combine(Folder, StateName);

    internal bool Exists => File.Exists(FilePath);

    /// <summary>
    /// Creates the folder, or takes back one an administrator made: inheritance off and the inherited entries discarded, SYSTEM
    /// and Administrators by SID, owned by Administrators.
    /// </summary>
    /// <returns><see langword="null"/>, or why nothing was touched.</returns>
    /// <remarks>
    /// <b>Nothing is touched through a link, or in a folder somebody else owns.</b> Any local account can create folders under
    /// <c>ProgramData</c>, so this one may exist before setup: as a junction, replacing its permissions would replace those of
    /// whatever folder it points to, a site's included; as a folder its maker owns, the maker could give the permissions back
    /// to itself afterwards. Both are refused, and a person looks.
    /// </remarks>
    internal string? Prepare()
    {
        if (!harden)
        {
            Directory.CreateDirectory(Folder);
            return null;
        }
        for (var path = Folder; path is not null; path = Path.GetDirectoryName(path))
        {
            if (Directory.Exists(path) && File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
                return $"{path} is a link. Look at where it points, remove it by hand, and run setup again.";
        }
        var localSystem = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var directory = new DirectoryInfo(Folder);
        if (directory.Exists && directory.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) is var owner &&
            owner != localSystem && owner != administrators)
            return $"{Folder} was made by {owner}, not by WPShield. Look inside, delete it by hand, and run setup again.";

        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { localSystem, administrators })
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        security.SetOwner(administrators);
        if (directory.Exists) directory.SetAccessControl(security);
        else
        {
            // The folder above is made the ordinary way, as 'wpshield install' makes it: creating it with this folder's
            // permissions would lock it to administrators too.
            Directory.CreateDirectory(Path.GetDirectoryName(Folder)!);
            directory.Create(security);
        }
        return null;
    }

    internal void Save(MailVaultContent content)
    {
        var plain = JsonSerializer.SerializeToUtf8Bytes(content, Json);
        try
        {
            Write(FilePath, ProtectedData.Protect(plain, Entropy, DataProtectionScope.LocalMachine));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>The settings and password, or <see langword="null"/> when none were saved.</summary>
    /// <exception cref="InvalidDataException">The file is not one this machine wrote, or not whole.</exception>
    internal MailVaultContent? Load()
    {
        if (!Exists) return null;
        var sealedBytes = Bounded(FilePath);
        byte[] plain;
        try
        {
            plain = ProtectedData.Unprotect(sealedBytes, Entropy, DataProtectionScope.LocalMachine);
        }
        catch (CryptographicException)
        {
            throw new InvalidDataException("The mail settings were not written on this machine by 'wpshield notify setup'.");
        }
        try
        {
            var content = JsonSerializer.Deserialize<MailVaultContent>(plain, Json) ?? throw new InvalidDataException("The mail settings are empty.");
            return content with { Settings = content.Settings.Checked() };
        }
        catch (Exception exception) when (exception is JsonException or CliArgumentException or NotSupportedException)
        {
            throw new InvalidDataException("The mail settings could not be read back: " + exception.GetType().Name);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    internal NotifyState LoadState()
    {
        if (!File.Exists(StatePath)) return new();
        try
        {
            return JsonSerializer.Deserialize<NotifyState>(Bounded(StatePath), Json) ?? new();
        }
        catch (JsonException)
        {
            // What was sent is lost, never what to send: the next mail may repeat a signal, and no signal is skipped.
            return new();
        }
    }

    internal void SaveState(NotifyState state) => Write(StatePath, JsonSerializer.SerializeToUtf8Bytes(state.Trimmed(), Json));

    /// <summary>Removes what <c>setup</c> wrote. The folder stays, with its permissions.</summary>
    internal bool Remove()
    {
        var removed = false;
        foreach (var path in new[] { FilePath, StatePath })
        {
            if (!File.Exists(path)) continue;
            File.Delete(path);
            removed = true;
        }
        return removed;
    }

    private static byte[] Bounded(string path)
    {
        var info = new FileInfo(path);
        if (info.Length > MaxBytes)
            throw new InvalidDataException(string.Create(CultureInfo.InvariantCulture, $"{info.Name} is larger than {MaxBytes} bytes."));
        return File.ReadAllBytes(path);
    }

    /// <summary>Written beside, then moved over: a run that stops half-way leaves the earlier file whole.</summary>
    private static void Write(string path, byte[] bytes)
    {
        var temporary = path + ".new";
        File.WriteAllBytes(temporary, bytes);
        File.Move(temporary, path, overwrite: true);
    }
}
