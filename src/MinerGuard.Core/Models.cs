namespace MinerGuard.Core;

public enum FindingSeverity
{
    Informational = 0,
    Suspicious = 1,
    Probable = 2,
    Confirmed = 3
}

public enum FindingCategory
{
    Process,
    Startup,
    Service,
    ScheduledTask
}

public sealed record FindingEvidence(string RuleId, string Description, int Score);

public sealed record ScanFinding(
    FindingCategory Category,
    string Name,
    string Location,
    int RiskScore,
    FindingSeverity Severity,
    IReadOnlyList<FindingEvidence> Evidence,
    string? Sha256 = null,
    string? Details = null);

public sealed record CollectorResult(
    string Collector,
    int Examined,
    IReadOnlyList<ScanFinding> Findings,
    IReadOnlyList<string> Errors);

public sealed record ScanReport(
    DateTimeOffset StartedAt,
    DateTimeOffset FinishedAt,
    IReadOnlyList<CollectorResult> Results)
{
    public int Examined => Results.Sum(x => x.Examined);
    public IReadOnlyList<ScanFinding> Findings => Results.SelectMany(x => x.Findings)
        .OrderByDescending(x => x.RiskScore)
        .ToArray();
    public IReadOnlyList<string> Errors => Results.SelectMany(x => x.Errors).ToArray();
}

public sealed record DetectionSubject(
    FindingCategory Category,
    string Name,
    string Location,
    string? Command = null,
    bool? HasValidSignature = null,
    bool StartsAutomatically = false,
    double? CpuPercent = null,
    long? WorkingSetMb = null,
    int? ProcessId = null,
    int? ParentProcessId = null,
    string? ParentProcessName = null,
    string? Sha256 = null,
    PortableExecutableInfo? PortableExecutable = null);

public sealed record PortableExecutableInfo(
    string Architecture,
    int SectionCount,
    double HighestSectionEntropy,
    bool HasWritableExecutableSection,
    bool IsDotNet);
