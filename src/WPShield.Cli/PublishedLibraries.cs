using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Text;
using System.Text.Json;

namespace WPShield.Cli;

/// <summary>
/// Whether each program in the package finds, among the one copy of each library the directory holds, the release it was
/// built with (ADR 0003, amendment 1).
/// </summary>
/// <remarks>
/// <para>
/// <c>wpshield publish</c> puts the gateway and <c>wpshield.exe</c> in one directory. Where both bring a file, the copy left
/// behind is the one with the newer timestamp, and nothing makes it the one each program asked for, so a file name proves
/// nothing about it. ModelContextProtocol 2.5.0 brought Microsoft.Extensions 11 to <c>wpshield.exe</c> while the gateway
/// brought 10: the directory kept the gateway's copies, <c>wpshield mcp</c> could not load the 11 it asked for, and every
/// test passed, because the tests run each program from its own build.
/// </para>
/// <para>
/// Each program's <c>deps.json</c> says which assembly version and which file version of each managed file it was built
/// with. Another assembly version is refused either way: a lower one does not load, and a higher one is a release that
/// program was never built or tested with. An older patch of the same assembly version is refused too, because the program
/// would run without fixes it was built with. A newer patch is accepted: it is the same release, serviced, as a patched
/// shared runtime would be.
/// </para>
/// </remarks>
internal static class PublishedLibraries
{
    /// <summary>The most disagreements a refusal lists; the rest are counted.</summary>
    internal const int Listed = 12;

    /// <summary>The largest <c>deps.json</c> this reads. The gateway's is about 150 KB.</summary>
    private const long MaximumDepsBytes = 16 * 1024 * 1024;

    /// <summary>A managed file as a program's <c>deps.json</c> names it.</summary>
    internal sealed record Expected(string FileName, Version AssemblyVersion, Version? FileVersion);

    /// <summary>The copy in the directory. <see cref="AssemblyVersion"/> is null when the file is not an assembly.</summary>
    internal sealed record Found(Version? AssemblyVersion, Version FileVersion);

    /// <summary>How many files of one program were compared, and every one that disagrees.</summary>
    internal sealed record Reading(int Compared, IReadOnlyList<string> Disagreements);

    /// <summary>Compares what <paramref name="program"/> was built with, by its <c>deps.json</c>, with the directory it runs from.</summary>
    internal static Reading Check(string directory, string program)
    {
        var depsName = Path.ChangeExtension(program, ".deps.json");
        var deps = new FileInfo(Path.Combine(directory, depsName));
        if (!deps.Exists)
        {
            throw new CliArgumentException($"The publish output has no {depsName}, so what {program} was built with cannot be read.");
        }

        if (deps.Length > MaximumDepsBytes)
        {
            throw new CliArgumentException($"{depsName} is larger than {MaximumDepsBytes / 1024 / 1024} MB, which no build of WPShield writes.");
        }

        var expected = Read(File.ReadAllText(deps.FullName), depsName);
        var disagreements = new List<string>();
        foreach (var file in expected)
        {
            var path = Path.Combine(directory, file.FileName);
            if (Disagreement(program, file, File.Exists(path) ? Inspect(path) : null) is { } disagreement)
            {
                disagreements.Add(disagreement);
            }
        }

        return new Reading(expected.Count, disagreements);
    }

    /// <summary>
    /// The managed files of the runtime target a <c>deps.json</c> names, with their versions. The program's own projects
    /// carry no version and are not read; nor are native files, which are not loaded by version.
    /// </summary>
    internal static IReadOnlyList<Expected> Read(string json, string name)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json);
        }
        catch (JsonException exception)
        {
            throw new CliArgumentException($"{name} could not be read: {exception.Message}");
        }

        using (document)
        {
            var root = document.RootElement;
            if (Property(Property(root, "runtimeTarget"), "name") is not { ValueKind: JsonValueKind.String } targetName
                || targetName.GetString() is not { Length: > 0 } target
                || Property(Property(root, "targets"), target) is not { ValueKind: JsonValueKind.Object } libraries)
            {
                throw new CliArgumentException($"{name} names no runtime target, so what the program was built with cannot be read.");
            }

            var expected = new List<Expected>();
            foreach (var library in libraries.EnumerateObject())
            {
                if (Property(library.Value, "runtime") is not { ValueKind: JsonValueKind.Object } runtime)
                {
                    continue;
                }

                foreach (var asset in runtime.EnumerateObject())
                {
                    if (Property(asset.Value, "assemblyVersion") is not { } assemblyVersion)
                    {
                        continue;
                    }

                    if (assemblyVersion.ValueKind != JsonValueKind.String
                        || !Version.TryParse(assemblyVersion.GetString(), out var assembly))
                    {
                        throw new CliArgumentException($"{name} gives {asset.Name} an assembly version that is not one.");
                    }

                    var file = Property(asset.Value, "fileVersion") is { ValueKind: JsonValueKind.String } fileVersion
                        && Version.TryParse(fileVersion.GetString(), out var parsed) ? parsed : null;
                    expected.Add(new Expected(Path.GetFileName(asset.Name), assembly, file));
                }
            }

            return expected;
        }
    }

    /// <summary>Reads the versions of the copy in the directory, without loading it.</summary>
    internal static Found Inspect(string path)
    {
        var info = FileVersionInfo.GetVersionInfo(path);
        var file = new Version(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart, info.FilePrivatePart);
        try
        {
            return new Found(AssemblyName.GetAssemblyName(path).Version, file);
        }
        catch (BadImageFormatException)
        {
            return new Found(null, file);
        }
    }

    /// <summary>What is wrong with the copy <paramref name="found"/> for a program built with <paramref name="expected"/>, or null.</summary>
    internal static string? Disagreement(string program, Expected expected, Found? found)
    {
        var built = $"built with {Describe(expected.AssemblyVersion, expected.FileVersion)}";
        if (found is null)
        {
            return $"{program}: {expected.FileName} is missing, {built}";
        }

        if (found.AssemblyVersion is not { } assembly)
        {
            return $"{program}: {expected.FileName} in the directory is not an assembly, {built}";
        }

        var holds = $"{program}: {expected.FileName} is {Describe(assembly, found.FileVersion)} in the directory, {built}";
        if (assembly < expected.AssemblyVersion)
        {
            return $"{holds}: a lower version does not load";
        }

        if (assembly > expected.AssemblyVersion)
        {
            return $"{holds}: another release than it was built and tested with";
        }

        if (expected.FileVersion is { } wanted && found.FileVersion < wanted)
        {
            return $"{holds}: an older patch than it was built with";
        }

        return null;
    }

    /// <summary>The refusal, with the first <see cref="Listed"/> disagreements and a count of the rest.</summary>
    internal static string Refusal(IReadOnlyList<string> disagreements)
    {
        var text = new StringBuilder();
        text.Append(CultureInfo.InvariantCulture,
            $"The two programs share one copy of each library, and {disagreements.Count} of their files disagree with what a program was built with:");
        foreach (var disagreement in disagreements.Take(Listed))
        {
            text.AppendLine().Append("  ").Append(disagreement);
        }

        if (disagreements.Count > Listed)
        {
            text.AppendLine().Append(CultureInfo.InvariantCulture, $"  and {disagreements.Count - Listed} more.");
        }

        text.AppendLine()
            .Append("A dependency that brings one program another release of a library the other ships too has to move both, ")
            .Append("or wait. The directory was not archived and must not be installed.");
        return text.ToString();
    }

    private static string Describe(Version assembly, Version? file) =>
        file is null ? $"{assembly}" : $"{assembly} (file {file})";

    private static JsonElement? Property(JsonElement? element, string name) =>
        element is { ValueKind: JsonValueKind.Object } value && value.TryGetProperty(name, out var property) ? property : null;
}
