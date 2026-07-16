namespace MinerGuard.Core;

public static class DetectionRules
{
    private static readonly string[] KnownMinerNames =
    [
        "xmrig", "minerd", "cpuminer", "phoenixminer", "lolminer", "gminer", "nbminer", "teamredminer"
    ];

    private static readonly string[] MiningTerms =
    [
        "stratum+tcp", "stratum+ssl", "pool.supportxmr", "nanopool", "nicehash", "--donate-level"
    ];

    public static ScanFinding? Evaluate(DetectionSubject subject)
    {
        var evidence = new List<FindingEvidence>();
        var searchable = $"{subject.Name} {subject.Location} {subject.Command}";

        if (KnownMinerNames.Any(x => searchable.Contains(x, StringComparison.OrdinalIgnoreCase)))
            evidence.Add(new("MG001", "Имя или команда совпадает с известным майнером", 90));

        if (MiningTerms.Any(x => searchable.Contains(x, StringComparison.OrdinalIgnoreCase)))
            evidence.Add(new("MG002", "Обнаружен характерный параметр майнинг-пула", 75));

        var userWritable = IsUserWritableLocation(subject.Location);
        if (subject.StartsAutomatically && userWritable)
            evidence.Add(new("MG003", "Автозапуск исполняемого файла из пользовательского каталога", 25));

        if (userWritable && subject.HasValidSignature == false)
            evidence.Add(new("MG004", "Неподписанный исполняемый файл в пользовательском каталоге", 20));

        if (LooksLikeEncodedPowerShell(subject.Command))
            evidence.Add(new("MG005", "Скрытый или закодированный запуск PowerShell", 70));

        if (subject.Category == FindingCategory.Service && subject.StartsAutomatically && userWritable)
            evidence.Add(new("MG006", "Автоматическая служба запускается вне системных каталогов", 35));

        if (subject.CpuPercent >= 65)
            evidence.Add(new("MG007", $"Устойчивая загрузка CPU: {subject.CpuPercent:F1}%", 30));

        if (subject.PortableExecutable is { HighestSectionEntropy: >= 7.2 } && subject.HasValidSignature == false)
            evidence.Add(new("MG008", "Высокая энтропия PE-секции у неподписанного файла", 25));

        if (subject.PortableExecutable?.HasWritableExecutableSection == true)
            evidence.Add(new("MG009", "PE-файл содержит одновременно исполняемую и записываемую секцию", 45));

        if (LooksLikeMisplacedSystemBinary(subject.Name, subject.Location))
            evidence.Add(new("MG010", "Имя системного процесса используется вне каталога Windows", 55));

        if (evidence.Count == 0)
            return null;

        var score = Math.Min(100, evidence.Sum(x => x.Score));
        var details = BuildDetails(subject);
        return new ScanFinding(subject.Category, subject.Name, subject.Location, score,
            Classify(score), evidence, subject.Sha256, details);
    }

    public static FindingSeverity Classify(int score) => score switch
    {
        >= 85 => FindingSeverity.Confirmed,
        >= 60 => FindingSeverity.Probable,
        >= 25 => FindingSeverity.Suspicious,
        _ => FindingSeverity.Informational
    };

    public static bool IsUserWritableLocation(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        var expanded = Environment.ExpandEnvironmentVariables(path).Trim('"');
        var markers = new[] { "\\AppData\\", "\\Temp\\", "\\Users\\Public\\", "\\Downloads\\" };
        return markers.Any(x => expanded.Contains(x, StringComparison.OrdinalIgnoreCase));
    }

    public static bool LooksLikeEncodedPowerShell(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return false;
        var hasPowerShell = command.Contains("powershell", StringComparison.OrdinalIgnoreCase) ||
                            command.Contains("pwsh", StringComparison.OrdinalIgnoreCase);
        var encoded = command.Contains("-enc", StringComparison.OrdinalIgnoreCase) ||
                      command.Contains("encodedcommand", StringComparison.OrdinalIgnoreCase);
        var hidden = command.Contains("-windowstyle hidden", StringComparison.OrdinalIgnoreCase) ||
                     command.Contains("-w hidden", StringComparison.OrdinalIgnoreCase);
        return hasPowerShell && (encoded || hidden);
    }

    public static bool LooksLikeMisplacedSystemBinary(string name, string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        var systemNames = new[] { "svchost", "lsass", "services", "csrss", "winlogon", "dwm", "conhost" };
        var normalizedName = Path.GetFileNameWithoutExtension(name);
        if (!systemNames.Contains(normalizedName, StringComparer.OrdinalIgnoreCase)) return false;
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
        return !Environment.ExpandEnvironmentVariables(path).Trim('"').StartsWith(windows, StringComparison.OrdinalIgnoreCase);
    }

    private static string? BuildDetails(DetectionSubject subject)
    {
        var parts = new List<string>();
        if (subject.ProcessId.HasValue) parts.Add($"PID {subject.ProcessId}");
        if (subject.ParentProcessId.HasValue)
            parts.Add($"родитель {subject.ParentProcessName ?? "?"} ({subject.ParentProcessId})");
        if (subject.CpuPercent.HasValue) parts.Add($"CPU {subject.CpuPercent:F1}%");
        if (subject.WorkingSetMb.HasValue) parts.Add($"RAM {subject.WorkingSetMb} МБ");
        if (subject.PortableExecutable is { } pe)
            parts.Add($"PE {pe.Architecture}, секций {pe.SectionCount}, entropy {pe.HighestSectionEntropy:F2}" +
                      (pe.IsDotNet ? ", .NET" : string.Empty));
        return parts.Count == 0 ? null : string.Join("; ", parts);
    }
}
