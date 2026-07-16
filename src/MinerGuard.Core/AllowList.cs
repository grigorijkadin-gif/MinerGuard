using System.Text.Json;

namespace MinerGuard.Core;

public sealed record AllowListDocument(string[]? Sha256 = null, string[]? Paths = null)
{
    public static AllowListDocument Empty { get; } = new([], []);
}

public sealed class AllowList
{
    private readonly HashSet<string> _hashes;
    private readonly string[] _paths;

    public AllowList(AllowListDocument document)
    {
        _hashes = new HashSet<string>(document.Sha256 ?? [], StringComparer.OrdinalIgnoreCase);
        _paths = (document.Paths ?? [])
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .Select(x => Environment.ExpandEnvironmentVariables(x).Trim().Trim('"'))
            .ToArray();
    }

    public bool Contains(ScanFinding finding)
    {
        if (!string.IsNullOrWhiteSpace(finding.Sha256) && _hashes.Contains(finding.Sha256)) return true;
        var location = Environment.ExpandEnvironmentVariables(finding.Location).Trim().Trim('"');
        return _paths.Any(pattern => PathMatches(location, pattern));
    }

    public static AllowList Load(string path)
    {
        if (!File.Exists(path)) return new AllowList(AllowListDocument.Empty);
        try
        {
            var document = JsonSerializer.Deserialize<AllowListDocument>(File.ReadAllText(path),
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? AllowListDocument.Empty;
            return new AllowList(document);
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            return new AllowList(AllowListDocument.Empty);
        }
    }

    public static (AllowList List, string Path) LoadDefault()
    {
        var current = Path.GetFullPath("whitelist.json");
        var besideApp = Path.Combine(AppContext.BaseDirectory, "whitelist.json");
        var selected = File.Exists(current) ? current : besideApp;
        return (Load(selected), selected);
    }

    private static bool PathMatches(string location, string pattern)
    {
        if (pattern.EndsWith("*", StringComparison.Ordinal))
            return location.StartsWith(pattern[..^1], StringComparison.OrdinalIgnoreCase);
        return string.Equals(location, pattern, StringComparison.OrdinalIgnoreCase);
    }
}
