using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace WPShield.Cli.Analyst;

/// <summary>
/// Where the analyst's provider keys may be saved (ADR 0010, amendment 1). Never the evidence store, never a setting:
/// a setting reaches the model through <c>list_settings</c> and stays in <c>settings_history</c> forever.
/// </summary>
internal interface IAnalystKeyStore
{
    /// <summary>The saved key for <paramref name="provider"/>, or <see langword="null"/>.</summary>
    string? Read(string provider);

    /// <summary>When the key for <paramref name="provider"/> was saved, or <see langword="null"/> when none is.</summary>
    DateTimeOffset? SavedAt(string provider);

    void Save(string provider, string key);

    /// <summary>Removes the saved key; <see langword="false"/> when there was none.</summary>
    bool Remove(string provider);
}

/// <summary>A store with no keys: what a host that was given none reads.</summary>
internal sealed class NoAnalystKeys : IAnalystKeyStore
{
    public static readonly NoAnalystKeys Instance = new();

    public string? Read(string provider) => null;

    public DateTimeOffset? SavedAt(string provider) => null;

    public void Save(string provider, string key) => throw new InvalidOperationException("This host has no key store.");

    public bool Remove(string provider) => false;
}

/// <summary>The rules a typed key must follow before it is saved.</summary>
internal static class AnalystKeys
{
    public const int MinKeyChars = 8;
    public const int MaxKeyChars = 1024;

    public static string? Normalize(string? key) => key?.Trim();

    /// <summary>
    /// Why a key read from an environment variable cannot be sent, as a phrase for a message, or <see langword="null"/>.
    /// The same rules as <see cref="Problem"/>; never the key.
    /// </summary>
    public static string? VariableProblem(string key) =>
        key.Length < MinKeyChars ? $"it is shorter than {MinKeyChars} characters"
        : key.Length > MaxKeyChars ? $"it is longer than {MaxKeyChars} characters"
        : key.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))
            ? "it contains a space, a line break or another invisible character, which pasting often leaves behind"
            : null;

    /// <summary>
    /// How a person removes an unusable variable; WPShield never changes the environment. A user variable hides a machine
    /// one, so the user scope comes first and the machine scope only if the message stays.
    /// </summary>
    public static (string English, string Spanish) VariableRemoval(string variable, bool machineWide)
    {
        var command = $"[Environment]::SetEnvironmentVariable('{variable}', $null, 'User')";
        return machineWide
            ? ($"{command} (it is also set for the whole machine: if this message stays, run the command with 'Machine' instead of 'User' in an elevated PowerShell)",
                $"{command} (también está definida para todo el equipo: si el aviso sigue, ejecuta el comando con 'Machine' en lugar de 'User' en PowerShell como administrador)")
            : (command, command);
    }

    /// <summary>The credential name for a provider: <c>WPShield/analyst/&lt;provider&gt;</c>.</summary>
    public static string TargetName(string provider)
    {
        if (string.IsNullOrEmpty(provider) || provider.Length > 32 || !provider.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-'))
            throw new ArgumentException("A provider name is lowercase letters, digits and dashes.", nameof(provider));
        return "WPShield/analyst/" + provider;
    }

    /// <summary>
    /// Why a typed key cannot be saved, or <see langword="null"/> when it can. Messages never repeat the key.
    /// </summary>
    public static (string English, string Spanish)? Problem(string? key)
    {
        if (string.IsNullOrEmpty(key)) return ("The key is empty.", "La clave está vacía.");
        if (key.Length < MinKeyChars)
            return ($"The key is shorter than {MinKeyChars} characters; check that it was pasted whole.",
                $"La clave tiene menos de {MinKeyChars} caracteres; revisa que se haya pegado completa.");
        if (key.Length > MaxKeyChars)
            return ($"The key is longer than {MaxKeyChars} characters.", $"La clave tiene más de {MaxKeyChars} caracteres.");
        if (key.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
            return ("The key contains a space, a line break or a control character; paste it again without them.",
                "La clave tiene un espacio, un salto de línea o un carácter de control; pégala de nuevo sin ellos.");
        return null;
    }
}

/// <summary>
/// The analyst's keys in the Windows Credential Manager of the account that runs it: generic credentials named
/// <c>WPShield/analyst/&lt;provider&gt;</c>, encrypted at rest by Windows for that user. The user's own processes can
/// read them, as they can read a user environment variable; unlike <c>HKCU\Environment</c>, they are not clear text.
/// </summary>
internal sealed class WindowsCredentialStore : IAnalystKeyStore
{
    private const uint CredTypeGeneric = 1;
    private const uint CredPersistLocalMachine = 2;
    private const int ErrorNotFound = 1168;
    private const string UserName = "WPShield";

    public string? Read(string provider)
    {
        var target = AnalystKeys.TargetName(provider);
        if (!CredRead(target, CredTypeGeneric, 0, out var pointer)) return NotFoundOrThrow();
        try
        {
            var credential = Marshal.PtrToStructure<Credential>(pointer);
            if (credential.CredentialBlob == IntPtr.Zero || credential.CredentialBlobSize == 0) return null;
            var bytes = new byte[credential.CredentialBlobSize];
            Marshal.Copy(credential.CredentialBlob, bytes, 0, bytes.Length);
            try
            {
                return Encoding.Unicode.GetString(bytes);
            }
            finally
            {
                Array.Clear(bytes);
            }
        }
        finally
        {
            CredFree(pointer);
        }
    }

    public DateTimeOffset? SavedAt(string provider)
    {
        var target = AnalystKeys.TargetName(provider);
        if (!CredRead(target, CredTypeGeneric, 0, out var pointer))
        {
            NotFoundOrThrow();
            return null;
        }
        try
        {
            var written = Marshal.PtrToStructure<Credential>(pointer).LastWritten;
            var ticks = ((long)written.dwHighDateTime << 32) | (uint)written.dwLowDateTime;
            return ticks <= 0 ? null : DateTimeOffset.FromFileTime(ticks).ToUniversalTime();
        }
        finally
        {
            CredFree(pointer);
        }
    }

    public void Save(string provider, string key)
    {
        var target = AnalystKeys.TargetName(provider);
        if (AnalystKeys.Problem(key) is { } problem) throw new ArgumentException(problem.English, nameof(key));
        var bytes = Encoding.Unicode.GetBytes(key);
        var blob = Marshal.AllocCoTaskMem(bytes.Length);
        var targetName = Marshal.StringToCoTaskMemUni(target);
        var userName = Marshal.StringToCoTaskMemUni(UserName);
        try
        {
            Marshal.Copy(bytes, 0, blob, bytes.Length);
            var credential = new Credential
            {
                Type = CredTypeGeneric,
                TargetName = targetName,
                CredentialBlobSize = (uint)bytes.Length,
                CredentialBlob = blob,
                Persist = CredPersistLocalMachine,
                UserName = userName
            };
            if (!CredWrite(ref credential, 0))
                throw new InvalidOperationException(Message("saved", Marshal.GetLastWin32Error()));
        }
        finally
        {
            Marshal.Copy(new byte[bytes.Length], 0, blob, bytes.Length);
            Array.Clear(bytes);
            Marshal.FreeCoTaskMem(blob);
            Marshal.FreeCoTaskMem(targetName);
            Marshal.FreeCoTaskMem(userName);
        }
    }

    public bool Remove(string provider)
    {
        if (CredDelete(AnalystKeys.TargetName(provider), CredTypeGeneric, 0)) return true;
        NotFoundOrThrow();
        return false;
    }

    private static string? NotFoundOrThrow()
    {
        var error = Marshal.GetLastWin32Error();
        if (error == ErrorNotFound) return null;
        throw new InvalidOperationException(Message("read", error));
    }

    private static string Message(string action, int error) =>
        $"The key could not be {action} in the Windows Credential Manager ({new Win32Exception(error).Message}, error {error}).";

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Credential
    {
        public uint Flags;
        public uint Type;
        public IntPtr TargetName;
        public IntPtr Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public uint CredentialBlobSize;
        public IntPtr CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public IntPtr Attributes;
        public IntPtr TargetAlias;
        public IntPtr UserName;
    }

    [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CredRead(string target, uint type, uint flags, out IntPtr credential);

    [DllImport("advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CredWrite(ref Credential credential, uint flags);

    [DllImport("advapi32.dll", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CredDelete(string target, uint type, uint flags);

    [DllImport("advapi32.dll", SetLastError = false)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern void CredFree(IntPtr buffer);
}
